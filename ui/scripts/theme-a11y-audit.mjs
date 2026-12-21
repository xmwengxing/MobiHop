/**
 * 主题与触控基线的**真实浏览器**审计（P1-6）。
 *
 * 为什么不能只读 CSS：40px 是「命中区」要求，而 `min-height` 会被
 * `display: inline` 的按钮完全忽略；反过来，主题是否真的翻转也只能在
 * 渲染后的计算样式里看（CSS 变量解析、color-mix、透明叠加都在浏览器里发生）。
 * 所以这里用无头 Chrome + CDP 逐个量 `getBoundingClientRect()`。
 *
 * 用法：node scripts/theme-a11y-audit.mjs
 * 依赖：`ui/dist` 已构建（`npm run build`）。脚本自己起静态服务，不依赖 mhopd。
 */
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { extname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { launchChrome, newPage, sleep } from './browser-driver.mjs';

const dist = fileURLToPath(new URL('../dist/', import.meta.url));
const MIN_TARGET = 40;
const files = { '.html': 'text/html; charset=utf-8', '.css': 'text/css', '.js': 'text/javascript' };

const server = createServer(async (req, res) => {
  const path = new URL(req.url, 'http://127.0.0.1').pathname;
  const name = /^\/(gui|mini)\/?$/.test(path) ? 'gui.html' : /^\/(full)?\/?$/.test(path) ? 'index.html' : path.slice(1);
  if (!/^(?:index\.html|gui\.html|assets\/[\w.-]+)$/.test(name)) { res.writeHead(404).end(); return; }
  try {
    const data = await readFile(join(dist, name));
    res.writeHead(200, { 'Content-Type': files[extname(name)] ?? 'application/octet-stream' }).end(data);
  } catch {
    res.writeHead(404).end();
  }
});
await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
const origin = `http://127.0.0.1:${server.address().port}`;

const browser = await launchChrome();
const failures = [];
const note = (ok, label, detail = '') => {
  console.log(`${ok ? '  ✓' : '  ✗'} ${label}${detail ? ` — ${detail}` : ''}`);
  if (!ok) failures.push(label);
};

/** 收集当前页面所有可见可交互元素及其命中区尺寸。 */
const COLLECT = `(() => {
  const selector = "button, [role='button'], [role='switch'], [role='tab'], a[href], input:not([type='hidden']):not([type='checkbox']):not([type='radio']), select, textarea";
  const out = [];
  for (const el of document.querySelectorAll(selector)) {
    if (el.closest("[data-touch='compact']") || el.classList.contains('console-scrim')) continue;
    const rect = el.getBoundingClientRect();
    if (rect.width === 0 || rect.height === 0) continue;
    const style = getComputedStyle(el);
    if (style.visibility === 'hidden' || style.display === 'none') continue;
    // 页面外的 skip link（translateY 移出视口）不算可达入口。
    if (rect.bottom < 0 || rect.top > innerHeight) continue;
    out.push({
      tag: el.tagName.toLowerCase(),
      cls: (typeof el.className === 'string' ? el.className : '').slice(0, 90),
      label: (el.getAttribute('aria-label') || el.textContent || '').trim().slice(0, 40),
      w: Math.round(rect.width * 10) / 10,
      h: Math.round(rect.height * 10) / 10,
    });
  }
  return out;
})()`;

/**
 * 浅色对比度探针：在浏览器里解析真实前景/背景（含 alpha 叠加到祖先背景），
 * 按 WCAG 2.x 相对亮度公式算比值。
 *
 * 为什么不查表：浅色主题的底色可能是半透明叠加（`bg-slate-950/70` 叠在白底上），
 * 只有解析后的最终颜色才是用户看到的颜色。
 */
const CONTRAST = `(() => {
  /**
   * 解析计算样式里的颜色。
   *
   * getComputedStyle 对现代色彩空间会原样保留 oklch() / color-mix()（不换算成 rgb），
   * 只认 rgb() 的解析器会把它们当成「无背景」—— 于是广色域/半透明背景被漏掉，
   * 元素被误判成直接叠在 body 底色上，算出来的对比度是假的。
   * 这里用 canvas 交给浏览器自己换算成 sRGB 像素。
   */
  const swatch = document.createElement('canvas');
  swatch.width = swatch.height = 1;
  const swatchCtx = swatch.getContext('2d', { willReadFrequently: true });
  const parse = (value) => {
    if (!value || value === 'transparent' || value === 'none') return null;
    const direct = value.match(/^rgba?\\(([^)]+)\\)$/);
    if (direct) {
      const parts = direct[1].split(/[ ,/]+/).filter(Boolean).map(Number);
      return { r: parts[0], g: parts[1], b: parts[2], a: parts.length > 3 ? parts[3] : 1 };
    }
    swatchCtx.clearRect(0, 0, 1, 1);
    swatchCtx.fillStyle = value;
    swatchCtx.fillRect(0, 0, 1, 1);
    const px = swatchCtx.getImageData(0, 0, 1, 1).data;
    return { r: px[0], g: px[1], b: px[2], a: px[3] / 255 };
  };
  const over = (fg, bg) => ({
    r: fg.r * fg.a + bg.r * (1 - fg.a),
    g: fg.g * fg.a + bg.g * (1 - fg.a),
    b: fg.b * fg.a + bg.b * (1 - fg.a),
    a: 1,
  });
  const luminance = ({ r, g, b }) => {
    const channel = (v) => {
      const c = v / 255;
      return c <= 0.03928 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4);
    };
    return 0.2126 * channel(r) + 0.7152 * channel(g) + 0.0722 * channel(b);
  };
  const ratio = (a, b) => {
    const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
    return Math.round(((hi + 0.05) / (lo + 0.05)) * 100) / 100;
  };
  /** 沿祖先链把半透明背景叠成不透明底色。 */
  const effectiveBg = (el) => {
    const layers = [];
    for (let node = el; node; node = node.parentElement) {
      const color = parse(getComputedStyle(node).backgroundColor);
      if (color && color.a > 0) layers.push(color);
      if (color && color.a === 1) break;
    }
    let base = { r: 255, g: 255, b: 255, a: 1 };
    for (const layer of layers.reverse()) base = over(layer, base);
    return base;
  };
  const targets = [
    { sel: '.console-nav a', label: '侧栏导航项', min: 4.5 },
    { sel: '.console-nav a[aria-current="page"]', label: '侧栏当前项', min: 4.5 },
    { sel: '.console-subnav > a', label: '页内导航', min: 4.5 },
    { sel: '.console-page-title h1', label: '页面标题', min: 3 },
    { sel: '.console-page-title p', label: '页面副标题', min: 4.5 },
    { sel: '.console-breadcrumb', label: '面包屑', min: 4.5 },
    { sel: '.console-button', label: '常规按钮', min: 4.5 },
    { sel: '.console-link', label: '文字链接', min: 4.5 },
    { sel: '.console-status', label: '状态胶囊', min: 4.5 },
    { sel: '.console-card', label: '卡片容器描边', min: 3, useBorder: true },
    { sel: '.console-input', label: '输入框', min: 4.5 },
  ];
  const rows = [];
  let unreadable = 0;
  for (const target of targets) {
    const el = document.querySelector(target.sel);
    if (!el) continue;
    const style = getComputedStyle(el);
    const bg = effectiveBg(el);
    const raw = parse(target.useBorder ? style.borderTopColor : style.color);
    if (!raw) continue;
    const fg = over(raw, bg);
    const value = ratio(fg, bg);
    if (value < target.min) unreadable += 1;
    rows.push({
      label: target.label,
      ratio: value,
      min: target.min,
      detail: \`fg=\${target.useBorder ? style.borderTopColor : style.color} bg=rgb(\${Math.round(bg.r)}, \${Math.round(bg.g)}, \${Math.round(bg.b)})\`,
    });
  }
  return { rows, unreadable };
})()`;
/** 读取若干探针元素的实际前景 / 背景色（计算样式，不是源码）。 */
/**
 * 全页面浅底浅字扫描：遍历所有**直接含可见文字**的元素，逐个算对比度。
 *
 * 为什么需要：外壳控件只有十来个，真正会翻车的是卡片正文、表格单元格、
 * 徽章说明 —— 它们大量使用 `text-slate-200/300/400`，而这些档位在浅色下
 * 已被整体翻转；一旦映射表定错，就是大面积「浅底浅字」。
 * 判定口径：字号 ≥ 18px（或 ≥ 14px 且加粗）按 3:1，其余按 4.5:1。
 */
const DEEP_SCAN = `(() => {
  /**
   * 解析计算样式里的颜色。
   *
   * getComputedStyle 对现代色彩空间会原样保留 oklch() / color-mix()（不换算成 rgb），
   * 只认 rgb() 的解析器会把它们当成「无背景」—— 于是广色域/半透明背景被漏掉，
   * 元素被误判成直接叠在 body 底色上，算出来的对比度是假的。
   * 这里用 canvas 交给浏览器自己换算成 sRGB 像素。
   */
  const swatch = document.createElement('canvas');
  swatch.width = swatch.height = 1;
  const swatchCtx = swatch.getContext('2d', { willReadFrequently: true });
  const parse = (value) => {
    if (!value || value === 'transparent' || value === 'none') return null;
    const direct = value.match(/^rgba?\\(([^)]+)\\)$/);
    if (direct) {
      const parts = direct[1].split(/[ ,/]+/).filter(Boolean).map(Number);
      return { r: parts[0], g: parts[1], b: parts[2], a: parts.length > 3 ? parts[3] : 1 };
    }
    swatchCtx.clearRect(0, 0, 1, 1);
    swatchCtx.fillStyle = value;
    swatchCtx.fillRect(0, 0, 1, 1);
    const px = swatchCtx.getImageData(0, 0, 1, 1).data;
    return { r: px[0], g: px[1], b: px[2], a: px[3] / 255 };
  };
  const over = (fg, bg) => ({
    r: fg.r * fg.a + bg.r * (1 - fg.a),
    g: fg.g * fg.a + bg.g * (1 - fg.a),
    b: fg.b * fg.a + bg.b * (1 - fg.a),
    a: 1,
  });
  const luminance = ({ r, g, b }) => {
    const channel = (v) => {
      const c = v / 255;
      return c <= 0.03928 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4);
    };
    return 0.2126 * channel(r) + 0.7152 * channel(g) + 0.0722 * channel(b);
  };
  const ratio = (a, b) => {
    const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
    return Math.round(((hi + 0.05) / (lo + 0.05)) * 100) / 100;
  };
  const effectiveBg = (el) => {
    const layers = [];
    for (let node = el; node; node = node.parentElement) {
      const color = parse(getComputedStyle(node).backgroundColor);
      if (color && color.a > 0) layers.push(color);
      if (color && color.a === 1) break;
    }
    let base = { r: 255, g: 255, b: 255, a: 1 };
    for (const layer of layers.reverse()) base = over(layer, base);
    return base;
  };
  const bad = [];
  let checked = 0;
  for (const el of document.querySelectorAll('body *')) {
    // 只看自己直接承载文字的元素（避免父节点把子节点文字算两遍）。
    const own = [...el.childNodes].filter((n) => n.nodeType === 3).map((n) => n.textContent.trim()).join('').trim();
    if (!own) continue;
    const rect = el.getBoundingClientRect();
    if (rect.width === 0 || rect.height === 0) continue;
    const style = getComputedStyle(el);
    if (style.visibility === 'hidden' || style.display === 'none' || Number(style.opacity) < 0.2) continue;
    if (rect.bottom < 0 || rect.top > innerHeight) continue;
    const fgRaw = parse(style.color);
    if (!fgRaw) continue;
    const bg = effectiveBg(el);
    const value = ratio(over(fgRaw, bg), bg);
    const size = parseFloat(style.fontSize);
    const weight = Number(style.fontWeight) || 400;
    const large = size >= 18 || (size >= 14 && weight >= 700);
    const min = large ? 3 : 4.5;
    checked += 1;
    if (value < min) {
      bad.push({
        ratio: value,
        min,
        text: own.slice(0, 32),
        cls: (typeof el.className === 'string' ? el.className : '').slice(0, 80),
        fg: style.color,
        bg: 'rgb(' + Math.round(bg.r) + ', ' + Math.round(bg.g) + ', ' + Math.round(bg.b) + ')',
        chain: (() => {
          const parts = [];
          for (let node = el; node && parts.length < 5; node = node.parentElement) {
            const c = getComputedStyle(node).backgroundColor;
            if (c && c !== 'rgba(0, 0, 0, 0)') parts.push(node.tagName.toLowerCase() + '=' + c);
          }
          return parts.join(' < ');
        })(),
      });
    }
  }
  return { checked, bad };
})()`;

const PROBE = `(() => {
  const read = (sel) => {
    const el = document.querySelector(sel);
    if (!el) return null;
    const s = getComputedStyle(el);
    return { fg: s.color, bg: s.backgroundColor, border: s.borderColor };
  };
  return {
    body: read('body'),
    nav: read('.console-nav a'),
    button: read('.console-button'),
    card: read('.console-card'),
    input: read('.console-input'),
    theme: document.documentElement.getAttribute('data-theme'),
    scheme: getComputedStyle(document.documentElement).colorScheme,
  };
})()`;

try {
  const page = await newPage(browser.endpoint);
  await page.call('Page.enable');
  await page.resize(1440, 1000);

  // 高负载门禁下 `Page.navigate` 返回时 JS 可能还没执行；固定 sleep 会量到空壳。
  // 所有 WebUI 导航都等到主题属性与控制台外壳挂载，再让调用方断言语义。
  const waitTheme = () => page.until(
    `!!document.querySelector(".console-nav a") && document.documentElement.getAttribute("data-theme") !== null`,
    '控制台主题初始化',
    10_000,
  );
  const goto = async (route) => {
    await page.nav(`${origin}/${route ? `#${route}` : ''}`);
    await waitTheme();
    await page.until(
      `(document.querySelector("main")?.innerText.length ?? 0) > 20`,
      `页面内容加载 ${route ?? 'overview'}`,
      10_000,
    );
  };

  // ---------------- ① 主题：跟随系统 + 显式切换 ----------------
  console.log('\n== 主题 ==');
  await goto();
  await page.evaluate(`localStorage.removeItem('mhop.theme')`);
  await goto();
  const darkDefault = await page.evaluate(PROBE);
  note(darkDefault.theme === 'dark', '未选择时默认深色（系统为深色）', `data-theme=${darkDefault.theme}`);
  note(darkDefault.scheme === 'dark', 'color-scheme 与 data-theme 一致', darkDefault.scheme);

  // 显式浅色：点设置页的按钮走真实交互路径，而不是只改属性。
  await page.evaluate(`localStorage.setItem('mhop.locale','zh-CN')`);
  await goto('settings-access');
  await page.until(
    `[...document.querySelectorAll("button")].some((el) => el.textContent.trim() === "浅色")`,
    '设置页浅色按钮',
    10_000,
  );
  const clicked = await page.click('浅色');
  note(clicked === true, '设置页「浅色」按钮可点');
  await sleep(400);
  const light = await page.evaluate(PROBE);
  note(light.theme === 'light', '点击后 data-theme=light', light.theme);
  note(light.scheme === 'light', 'color-scheme 跟随到 light', light.scheme);
  note(light.body.bg !== darkDefault.body.bg, '页面底色真的变了', `${darkDefault.body.bg} → ${light.body.bg}`);
  note(light.nav.fg !== darkDefault.nav.fg, '导航文字色真的变了', `${darkDefault.nav.fg} → ${light.nav.fg}`);
  if (darkDefault.card && light.card) {
    note(light.card.bg !== darkDefault.card.bg, '卡片底色真的变了', `${darkDefault.card.bg} → ${light.card.bg}`);
  }

  // 刷新后仍是浅色（持久化）：必须真的重载页面，只改 hash 不算。
  await page.call('Page.reload');
  await waitTheme();
  const persisted = await page.evaluate(PROBE);
  note(persisted.theme === 'light', '刷新后仍为浅色（localStorage 持久化）', persisted.theme);

  // 跟随系统：清掉选择后按系统偏好解析。
  // 注意：只改 hash 不会重新加载页面，入口脚本不重跑 —— 必须强制整页重载。
  await page.evaluate(`localStorage.removeItem('mhop.theme')`);
  await page.call('Page.reload');
  await waitTheme();
  const backToSystem = await page.evaluate(PROBE);
  note(backToSystem.theme === 'dark', '清除选择后回到跟随系统', backToSystem.theme);

  // ---------------- ①b 浅色对比度（WCAG AA） ----------------
  // 浅色主题最大的风险是「浅底浅字」：令牌翻了但对比度不够，肉眼能读、读不清。
  // 这里量真实渲染后的前景/背景，而不是假设某组 hex 一定达标。
  console.log('\n== 浅色对比度（AA：正文 4.5:1，大字/图标 3:1） ==');
  await page.evaluate(`localStorage.setItem('mhop.theme','light')`);
  await page.call('Page.reload');
  await waitTheme();
  const contrast = await page.evaluate(CONTRAST);
  for (const row of contrast.rows) {
    note(row.ratio >= row.min, `${row.label} ${row.ratio}:1（需 ≥ ${row.min}）`, row.detail);
  }
  note(contrast.unreadable === 0, '无「浅底浅字」不可读组合', contrast.unreadable ? `${contrast.unreadable} 处` : '');
  // ---------------- ①c 全页面浅底浅字扫描 ----------------
  // 上面的探针只覆盖外壳控件；真正的风险在卡片/表格/徽章这些深层内容里
  // （它们用 slate-200/300 当正文，浅色下这些档位已被翻转）。
  console.log('\n== 浅色全文扫描（可见文本节点对比度） ==');
  const scanRoutes = ['overview', 'network-profiles', 'optimize-doctor', 'optimize-profiles', 'routing-table', 'diagnostics-events', 'diagnostics-bundle', 'security-access', 'service-process', 'agents-tools', 'agents-mcp', 'remote', 'remote-harnesses', 'remote-approvals', 'plugins', 'settings-about', 'compat'];
  let scanned = 0;
  const deepBad = [];
  for (const route of scanRoutes) {
    await goto(route);
    const result = await page.evaluate(DEEP_SCAN);
    scanned += result.checked;
    for (const row of result.bad) deepBad.push({ route, ...row });
  }
  note(scanned > 0, `已扫描 ${scanned} 个可见文本元素（12 个入口）`);
  note(deepBad.length === 0, '无低于 AA 阈值的可见正文', deepBad.length ? `${deepBad.length} 处` : '');
  for (const row of deepBad.slice(0, 40)) {
    console.log(`      ${row.route} ${row.ratio}:1（需 ${row.min}）"${row.text}" ${row.cls}`);
    console.log(`        fg=${row.fg} bg=${row.bg} chain=${row.chain}`);
  }
  // ---------------- ①d 深色不回归 ----------------
  // 验收③「现有视觉不回归」：浅色令牌是新增块，深色必须与改动前一致，
  // 且深色下同样不能有低对比度文本（原来的深色是人工调过的，这里只做兜底核对）。
  console.log('\n== 深色回归（浅色改动不得影响深色） ==');
  await page.evaluate(`localStorage.setItem('mhop.theme','dark')`);
  await page.call('Page.reload');
  await waitTheme();
  const darkProbe = await page.evaluate(PROBE);
  note(darkProbe.theme === 'dark', 'data-theme=dark', darkProbe.theme);
  note(darkProbe.body.bg === 'rgb(10, 16, 25)', '深色页面底色与改动前一致', darkProbe.body.bg);
  note(darkProbe.nav.fg === 'rgb(186, 201, 218)', '深色导航文字色与改动前一致', darkProbe.nav.fg);
  let darkScanned = 0;
  const darkBad = [];
  for (const route of scanRoutes) {
    await goto(route);
    const result = await page.evaluate(DEEP_SCAN);
    darkScanned += result.checked;
    for (const row of result.bad) darkBad.push({ route, ...row });
  }
  note(darkScanned > 0, `深色已扫描 ${darkScanned} 个可见文本元素`);
  // 口径调整：深色低对比度由「非阻塞登记」升级为**硬性失败**。
  // 原口径是「本轮没动深色令牌，43 处既有缺陷不阻塞、只登记」；现这 43 处已
  // 全部修复（深色 slate-500/600 与 cyan-600 重定值），深色与浅色自此同标准
  // 执行 AA，不得再以「既有缺陷」名义放行。
  note(darkBad.length === 0, '深色无低于 AA 阈值的可见正文', darkBad.length ? `${darkBad.length} 处` : '');
  for (const row of darkBad) {
    console.log(`      ${row.route} ${row.ratio}:1（需 ${row.min}）"${row.text}" ${row.cls}`);
    console.log(`        fg=${row.fg} bg=${row.bg} chain=${row.chain}`);
  }
  await page.evaluate(`localStorage.removeItem('mhop.theme')`);
  // ---------------- ② 触控基线 ----------------
  console.log('\n== 触控基线（40px） ==');
  const routes = ['overview', 'network-profiles', 'optimize-doctor', 'optimize-profiles', 'routing-table', 'diagnostics-events', 'diagnostics-bundle', 'security-access', 'service-process', 'agents-tools', 'agents-mcp', 'remote', 'remote-harnesses', 'remote-approvals', 'plugins', 'settings-about', 'compat'];
  const offenders = [];
  let measured = 0;
  for (const route of routes) {
    await goto(route);
    const items = await page.evaluate(COLLECT);
    measured += items.length;
    for (const item of items) {
      if (item.w < MIN_TARGET - 0.5 || item.h < MIN_TARGET - 0.5) offenders.push({ route, ...item });
    }
  }
  note(measured > 0, `已测量 ${measured} 个可交互元素（12 个入口）`);
  note(offenders.length === 0, '所有可交互元素命中区 ≥ 40×40', offenders.length ? `${offenders.length} 个不足` : '');
  for (const bad of offenders.slice(0, 25)) {
    console.log(`      ${bad.route} <${bad.tag}> ${bad.w}×${bad.h} "${bad.label}" ${bad.cls}`);
  }

  // 快速面板（600 宽）单独量一遍：窄面板最容易把按钮挤成两行而漏算。
  await page.resize(600, 760);
  await page.nav(`${origin}/gui`);
  // 固定 900ms 在高负载门禁下会量到尚未挂载的空壳（曾实测 0 个元素）；
  // 等到 React 真正挂载可交互元素再量，超时仍按失败处理。
  await page.until(
    `document.querySelectorAll("button, a[href], input, select, textarea").length > 0`,
    '快速面板出现可交互元素',
    10_000,
  );
  await sleep(150);
  const guiItems = await page.evaluate(COLLECT);
  const guiBad = guiItems.filter((item) => item.w < MIN_TARGET - 0.5 || item.h < MIN_TARGET - 0.5);
  note(guiItems.length > 0, `快速面板已测量 ${guiItems.length} 个可交互元素`);
  note(guiBad.length === 0, '快速面板命中区 ≥ 40×40', guiBad.length ? `${guiBad.length} 个不足` : '');
  for (const bad of guiBad.slice(0, 15)) {
    console.log(`      gui <${bad.tag}> ${bad.w}×${bad.h} "${bad.label}" ${bad.cls}`);
  }
  await page.resize(1440, 1000);

  // ---------------- ③ 多语言切换与英文态布局检查 ----------------
  console.log('\n== 多语言切换与英文态检查 ==');
  await goto('settings-access');
  await page.evaluate(`(() => {
    const sel = document.getElementById('settings-language');
    if (!sel) throw new Error('missing #settings-language');
    const setter = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value').set;
    setter.call(sel, 'en-US');
    sel.dispatchEvent(new Event('change', { bubbles: true }));
  })()`);
  await sleep(300);
  const enLang = await page.evaluate(`({ lang: document.documentElement.lang, attr: document.documentElement.getAttribute('data-locale'), text: document.querySelector('h1')?.textContent })`);
  note(enLang.lang === 'en-US' && enLang.attr === 'en-US', '切换至 English 后 html[lang/data-locale]=en-US', JSON.stringify(enLang));
  note(enLang.text === 'Settings', '切换至 English 后页面标题即时更新为 Settings', String(enLang.text));
  await page.call('Page.reload');
  await waitTheme();
  const enPersist = await page.evaluate(`({ lang: document.documentElement.lang, stored: localStorage.getItem('mhop.locale') })`);
  note(enPersist.lang === 'en-US' && enPersist.stored === 'en-US', '刷新后保留 English（localStorage 持久化）', JSON.stringify(enPersist));
  const enOverflow = [];
  for (const route of routes) {
    await goto(route);
    const sw = await page.evaluate(`({ scrollW: document.documentElement.scrollWidth, clientW: document.documentElement.clientWidth })`);
    if (sw.scrollW > sw.clientW + 2) enOverflow.push({ route, ...sw });
  }
  note(enOverflow.length === 0, '英文态 12 入口无整页横向溢出 (1440px)', enOverflow.length ? JSON.stringify(enOverflow) : '');
  await page.resize(600, 760);
  await page.nav(`${origin}/gui`);
  await page.until(`document.querySelectorAll("button, a[href]").length > 0`, '英文快速面板挂载', 10_000);
  await sleep(200);
  const guiEn = await page.evaluate(`({ scrollW: document.documentElement.scrollWidth, clientW: document.documentElement.clientWidth, lang: document.documentElement.lang })`);
  note(guiEn.lang === 'en-US' && guiEn.scrollW <= guiEn.clientW + 2, '英文快速面板无横向溢出 (600×760)', JSON.stringify(guiEn));
  await page.resize(1440, 1000);
  await page.evaluate(`localStorage.removeItem('mhop.locale')`);
} finally {
  await browser.stop();
  server.close();
}

console.log(`\n硬性失败: ${failures.length}`);
if (failures.length) {
  for (const label of failures) console.log(`  - ${label}`);
  process.exit(1);
}
console.log('主题与触控基线审计通过');
