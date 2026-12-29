#!/usr/bin/env node
/**
 * 文档门禁：
 *  1. docs/guide/zh 与 docs/guide/en 文件集合 1:1 镜像（29 篇正文 + README + _sidebar）
 *  2. 全部 Markdown 相对链接、锚点与图片真实存在且无线断链
 *  3. 不使用 私有工作区 等本机绝对路径；文档截图路径与语言目录一致
 *  4. 不含 Token / 私钥 / 真实凭据文本
 *  5. 每篇文档底部含返回文档首页的导航链接
 *
 * 用法：node scripts/check-docs.mjs
 */
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { dirname, extname, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { validatePlatformMatrix } from './check-platform-matrix.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO = resolve(HERE, '..');
const GUIDE = join(REPO, 'docs', 'guide');
const ZH = join(GUIDE, 'zh');
const EN = join(GUIDE, 'en');
const SCREENSHOT_ROOT = join(REPO, 'docs', 'assets', 'screenshots');

const EXPECTED_PAGES = [
  '01-getting-started/introduction.md',
  '01-getting-started/installation.md',
  '01-getting-started/quickstart-gui.md',
  '01-getting-started/quickstart-cli.md',
  '02-core-features/overview-topology.md',
  '02-core-features/network-management.md',
  '02-core-features/routing-and-exit.md',
  '02-core-features/optimize-and-doctor.md',
  '02-core-features/wake-on-lan.md',
  '03-agents-and-plugins/agent-hub.md',
  '03-agents-and-plugins/remote-agent.md',
  '03-agents-and-plugins/plugin-marketplace.md',
  '03-agents-and-plugins/plugin-file-transfer.md',
  '03-agents-and-plugins/plugin-relay-deploy.md',
  '03-agents-and-plugins/plugin-remote-desktop.md',
  '03-agents-and-plugins/plugin-authoring.md',
  '04-self-hosting-and-ops/self-hosted-relay.md',
  '04-self-hosting-and-ops/self-hosted-control.md',
  '04-self-hosting-and-ops/services-and-upgrade.md',
  '04-self-hosting-and-ops/docker-and-nas.md',
  '04-self-hosting-and-ops/performance-tuning.md',
  '05-security-and-reference/security-and-acl.md',
  '05-security-and-reference/diagnostics-logs.md',
  '05-security-and-reference/settings-and-i18n.md',
  '05-security-and-reference/cli-reference.md',
  '05-security-and-reference/config-reference.md',
  '05-security-and-reference/compatibility.md',
  '05-security-and-reference/troubleshooting.md',
  '05-security-and-reference/faq.md',
];
const EXPECTED_MIRROR_FILES = [...EXPECTED_PAGES, 'README.md', '_sidebar.md'].sort();

const errors = [];
const rel = (file) => relative(REPO, file).replaceAll(sep, '/');

function walk(dir, base = dir, out = []) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) walk(full, base, out);
    else out.push(relative(base, full).replaceAll(sep, '/'));
  }
  return out;
}

function checkMirror() {
  for (const [dir, label] of [[ZH, 'zh'], [EN, 'en']]) {
    if (!existsSync(dir)) {
      errors.push(`缺少目录：docs/guide/${label}`);
      continue;
    }
    const files = walk(dir).sort();
    for (const page of EXPECTED_MIRROR_FILES) {
      if (!files.includes(page)) errors.push(`docs/guide/${label} 缺少文件：${page}`);
    }
    for (const file of files) {
      if (!EXPECTED_MIRROR_FILES.includes(file)) errors.push(`docs/guide/${label} 存在未登记文件：${file}`);
    }
  }
  if (existsSync(ZH) && existsSync(EN)) {
    const zhFiles = walk(ZH).sort();
    const enFiles = walk(EN).sort();
    if (zhFiles.join('\n') !== enFiles.join('\n')) {
      errors.push('zh 与 en 文件集合不是 1:1 镜像');
    }
  }
  if (!existsSync(join(GUIDE, 'README.md'))) errors.push('缺少 docs/guide/README.md 总入口');
}

function stripIgnored(markdown) {
  return markdown
    .replace(/^```[\s\S]*?^```/gm, '')
    .replace(/`[^`\n]*`/g, '');
}

function headingSlug(text) {
  return text
    .replace(/\[([^\]]+)\]\([^)]+\)/g, '$1')
    .replace(/[`*_~]/g, '')
    .trim()
    .toLowerCase()
    .replace(/[^\p{L}\p{N}\s_-]/gu, '')
    .trim()
    .replace(/\s+/g, '-');
}

function anchorsOf(file) {
  const text = readFileSync(file, 'utf8').replace(/^```[\s\S]*?^```/gm, '');
  const seen = new Map();
  const anchors = new Set();
  for (const match of text.matchAll(/^#{1,6}\s+(.+?)\s*#*\s*$/gm)) {
    const base = headingSlug(match[1]);
    const count = seen.get(base) ?? 0;
    seen.set(base, count + 1);
    anchors.add(count === 0 ? base : `${base}-${count}`);
  }
  return anchors;
}

function decodeLink(raw) {
  try { return decodeURIComponent(raw); } catch { return raw; }
}

function checkLinks(file, localeDir) {
  const raw = readFileSync(file, 'utf8');
  const text = stripIgnored(raw);
  const dir = dirname(file);
  const isZh = localeDir === 'zh';
  for (const match of text.matchAll(/!?\[[^\]]*\]\(\s*([^)\s]+)(?:\s+"[^"]*")?\s*\)/g)) {
    const target = match[1].trim().replace(/^<|>$/g, '');
    if (!target) continue;
    if (/^(https?:|mailto:|tel:|mobihop:|data:)/i.test(target)) continue;
    if (/^[A-Za-z]:[\\/]/.test(target) || target.startsWith('file:')) {
      errors.push(`${rel(file)} 使用了本机绝对路径或 file URL：${target}`);
      continue;
    }
    if (/E:[\\/]Projects/i.test(target)) {
      errors.push(`${rel(file)} 泄露本机仓库路径：${target}`);
      continue;
    }
    const [pathPartRaw, anchorRaw] = target.split('#');
    const pathPart = decodeLink(pathPartRaw);
    const anchor = anchorRaw ? decodeLink(anchorRaw) : null;
    const targetFile = pathPart ? resolve(dir, pathPart) : file;
    if (!existsSync(targetFile)) {
      errors.push(`${rel(file)} 断链：${target}`);
      continue;
    }
    if (extname(targetFile).toLowerCase() === '.md' && anchor) {
      const anchors = anchorsOf(targetFile);
      if (!anchors.has(anchor)) errors.push(`${rel(file)} 锚点不存在：${target}（目标 ${rel(targetFile)}）`);
    }
    if (match[0].startsWith('!')) {
      const normalized = rel(targetFile);
      const expectedPrefix = `docs/assets/screenshots/${localeDir}/`;
      if (!normalized.startsWith(expectedPrefix) || !normalized.endsWith('.webp')) {
        errors.push(`${rel(file)} 图片必须来自 ${expectedPrefix} 且为 .webp：${target}`);
      }
      if (isZh && normalized.includes('/screenshots/en/')) errors.push(`${rel(file)} 中文文档引用了英文截图：${target}`);
    }
  }
}

function checkScreenshotsExistInManifest() {
  const manifestPath = join(SCREENSHOT_ROOT, 'manifest.json');
  if (!existsSync(manifestPath)) {
    errors.push('缺少 docs/assets/screenshots/manifest.json');
    return;
  }
  let manifest;
  try { manifest = JSON.parse(readFileSync(manifestPath, 'utf8')); } catch (error) {
    errors.push(`manifest.json 无法解析：${error.message}`);
    return;
  }
  const known = new Set((manifest.shots ?? []).map((shot) => `docs/assets/screenshots/${shot.file}`));
  for (const file of [ZH, EN]) {
    for (const page of walk(file)) {
      if (!page.endsWith('.md')) continue;
      const text = stripIgnored(readFileSync(join(file, page), 'utf8'));
      for (const match of text.matchAll(/!\[[^\]]*\]\(([^)\s]+)(?:\s+"[^"]*")?\)/g)) {
        const target = match[1].trim();
        if (/^(https?:|data:)/i.test(target)) continue;
        const resolved = rel(resolve(dirname(join(file, page)), decodeLink(target.split('#')[0])));
        if (!known.has(resolved)) errors.push(`${rel(join(file, page))} 引用了未登记在 manifest.json 的截图：${target}`);
      }
    }
  }
}

const SECRET_PATTERNS = [
  ['GitHub Token', /\b(?:ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})\b/g],
  ['npm Token', /\bnpm_[A-Za-z0-9]{30,}\b/g],
  ['AWS Access Key', /\bAKIA[0-9A-Z]{16}\b/g],
  ['私钥块', /-----BEGIN [A-Z ]*PRIVATE KEY-----/g],
];
const SECRET_ASSIGN = /\b(psk|token|password|secret|api[_-]?key)\b\s*[:=]\s*["']([^"'\s]{16,})["']/gi;

function checkSecrets(file) {
  const raw = readFileSync(file, 'utf8');
  for (const [label, pattern] of SECRET_PATTERNS) {
    pattern.lastIndex = 0;
    if (pattern.test(raw)) errors.push(`${rel(file)} 疑似泄露${label}`);
  }
  for (const match of raw.matchAll(SECRET_ASSIGN)) {
    const value = match[2];
    if (/^(<|.*(?:example|placeholder|mock|demo|your|xxx|\.\.\.).*)$/i.test(value)) continue;
    errors.push(`${rel(file)} 疑似包含真实凭据赋值：${match[1]}="${value.slice(0, 6)}…"`);
  }
}

function checkFooterAndLanguage(file, localeDir) {
  if (file.endsWith('_sidebar.md')) return;
  const raw = readFileSync(file, 'utf8').trimEnd();
  const tail = raw.slice(-900);
  const homeLink = '](../README.md)';
  if (!tail.includes(homeLink)) {
    errors.push(`${rel(file)} 底部缺少返回文档首页的导航链接（${homeLink}）`);
  }
  if (localeDir === 'zh' && !/返回：/.test(tail)) errors.push(`${rel(file)} 底部导航缺少「返回：」标识`);
  if (localeDir === 'en' && !/\*\*Back:\*\*/.test(tail)) errors.push(`${rel(file)} 底部导航缺少 **Back:** 标识`);
  if (localeDir === 'en' && /[\u4e00-\u9fff]/.test(raw.replace(/`[^`]*`/g, '').replace(/^```[\s\S]*?^```/gm, '').replace(/\]\([^)]*\)/g, ''))) {
    // 允许引用中文界面名/文件名；这里只检查正文是否误粘贴中文标签页标题之外的整段中文（启发式）。
    const chineseChars = (raw.match(/[\u4e00-\u9fff]/g) ?? []).length;
    if (chineseChars > 10) errors.push(`${rel(file)} 英文文档含较多中文字符（${chineseChars} 个），请确认未误贴中文内容`);
  }
}

function checkRequiredAnchorsAndMeta() {
  const guideIndex = join(GUIDE, 'README.md');
  if (existsSync(guideIndex)) {
    const text = readFileSync(guideIndex, 'utf8');
    if (!text.includes('zh/README.md') || !text.includes('en/README.md')) errors.push('docs/guide/README.md 缺少语言切换入口');
  }
  for (const [dir, label] of [[ZH, 'zh'], [EN, 'en']]) {
    const readme = join(dir, 'README.md');
    if (existsSync(readme)) {
      const text = readFileSync(readme, 'utf8');
      const other = label === 'zh' ? '../en/README.md' : '../zh/README.md';
      if (!text.includes(other)) errors.push(`docs/guide/${label}/README.md 缺少另一语言链接 ${other}`);
    }
    const sidebar = join(dir, '_sidebar.md');
    if (existsSync(sidebar)) {
      for (const page of EXPECTED_PAGES) {
        if (!readFileSync(sidebar, 'utf8').includes(`(${page})`)) errors.push(`docs/guide/${label}/_sidebar.md 缺少入口：${page}`);
      }
    }
  }
}

checkMirror();
for (const [dir, localeDir] of [[ZH, 'zh'], [EN, 'en']]) {
  if (!existsSync(dir)) continue;
  for (const page of walk(dir)) {
    if (!page.endsWith('.md')) continue;
    const file = join(dir, page);
    checkLinks(file, localeDir);
    checkFooterAndLanguage(file, localeDir);
    checkSecrets(file);
  }
}
if (existsSync(join(GUIDE, 'README.md'))) {
  checkLinks(join(GUIDE, 'README.md'), 'root');
  checkSecrets(join(GUIDE, 'README.md'));
}
checkScreenshotsExistInManifest();
checkRequiredAnchorsAndMeta();
errors.push(...validatePlatformMatrix(REPO));

if (errors.length) {
  console.error(`文档校验失败（${errors.length} 项）：`);
  for (const error of errors) console.error(`  - ${error}`);
  process.exit(1);
}
const zhCount = walk(ZH).filter((file) => file.endsWith('.md')).length;
const enCount = walk(EN).filter((file) => file.endsWith('.md')).length;
console.log(`✓ 文档校验通过：中文 ${zhCount} 篇 / 英文 ${enCount} 篇（各含 29 篇正文 + README + _sidebar），镜像一致、链接与锚点有效、截图已登记、无凭据泄露、平台矩阵一致`);