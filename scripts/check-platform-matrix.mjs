#!/usr/bin/env node
/**
 * 平台矩阵一致性校验：
 *  1. tools/platform-impact.json 结构、枚举与引用有效
 *  2. docs/PLATFORM_MATRIX.md 存在且覆盖全部平台标签
 *  3. 每条规则的 platforms / cross_checks 均已在真源中定义
 *  4. 关键路径必须命中预期规则（防止新代码静默落到 fallback）
 *  5. 交叉检查的 requires / hosts / cwd / args 完整有效
 *  6. 内置插件分平台 Manifest 片段完整、与源 Manifest（Windows 基线）一致
 *
 * 用法：node scripts/check-platform-matrix.mjs
 * 同时被 scripts/check-docs.mjs 引用（validatePlatformMatrix）。
 */
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const DEFAULT_REPO = resolve(HERE, '..');
const KNOWN_REQUIRES = new Set(['android-ndk', 'msvc-arm64', 'zig-linux-cross']);
const KNOWN_HOSTS = new Set(['windows', 'linux', 'macos']);
const KNOWN_TIERS = new Set(['A', 'B', 'C']);
const PLUGIN_OS = ['windows', 'linux', 'macos'];
const REQUIRED_FRAGMENT_KEYS = ['supported_os', 'entrypoint'];

function parseTopLevelManifest(text) {
  const values = new Map();
  for (const raw of text.split(/\r?\n/)) {
    if (/^\s*\[/.test(raw)) break;
    const match = /^([A-Za-z0-9_]+)[ \t]*=(.*)$/.exec(raw);
    if (!match) continue;
    const key = match[1];
    if (values.has(key)) return { error: `重复顶层键 ${key}` };
    values.set(key, match[2].trim());
  }
  return { values };
}

function parseManifestFragment(text) {
  const values = new Map();
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const match = /^([A-Za-z0-9_]+)[ \t]*=(.*)$/.exec(line);
    if (!match) return { error: `非法片段行：${line}` };
    const key = match[1];
    if (values.has(key)) return { error: `重复键 ${key}` };
    values.set(key, match[2].trim());
  }
  if (values.size === 0) return { error: '片段为空' };
  return { values };
}

function unquoteTomlString(value) {
  const match = /^"([^"]+)"$/.exec(value);
  return match ? match[1] : null;
}

export function validatePluginPlatformManifests(repoDir = DEFAULT_REPO) {
  const errors = [];
  const pluginsDir = join(repoDir, 'plugins');
  if (!existsSync(pluginsDir)) return ['缺少 plugins 目录'];
  const slugs = readdirSync(pluginsDir, { withFileTypes: true })
    .filter((entry) => entry.isDirectory())
    .map((entry) => entry.name)
    .sort();
  let checked = 0;
  for (const slug of slugs) {
    const pluginRoot = join(pluginsDir, slug);
    const basePath = join(pluginRoot, 'plugin', 'mhop-plugin.toml');
    if (!existsSync(basePath)) continue;
    checked += 1;
    const prefix = `plugins/${slug}`;
    const base = parseTopLevelManifest(readFileSync(basePath, 'utf8'));
    if (base.error) {
      errors.push(`${prefix}: 源 Manifest ${base.error}`);
      continue;
    }
    const fragments = {};
    for (const osName of PLUGIN_OS) {
      const fragmentPath = join(pluginRoot, 'plugin', 'platform', `${osName}.toml`);
      if (!existsSync(fragmentPath)) {
        errors.push(`${prefix}: 缺少平台片段 plugin/platform/${osName}.toml`);
        continue;
      }
      const parsed = parseManifestFragment(readFileSync(fragmentPath, 'utf8'));
      if (parsed.error) {
        errors.push(`${prefix}: plugin/platform/${osName}.toml ${parsed.error}`);
        continue;
      }
      fragments[osName] = parsed.values;
    }
    if (Object.keys(fragments).length !== PLUGIN_OS.length) continue;
    const referenceKeys = [...fragments.windows.keys()].sort();
    for (const osName of PLUGIN_OS) {
      const keys = [...fragments[osName].keys()].sort();
      if (keys.join(',') !== referenceKeys.join(',')) {
        errors.push(`${prefix}: platform/${osName}.toml 的键集合与其他平台片段不一致（${keys.join(',') || '空'} vs ${referenceKeys.join(',')}）`);
      }
      for (const key of keys) {
        if (!base.values.has(key)) {
          errors.push(`${prefix}: platform/${osName}.toml 覆盖了源 Manifest 中不存在的顶层键 ${key}`);
        }
      }
      for (const required of REQUIRED_FRAGMENT_KEYS) {
        if (!fragments[osName].has(required)) {
          errors.push(`${prefix}: platform/${osName}.toml 缺少必需键 ${required}`);
        }
      }
    }
    for (const key of referenceKeys) {
      if (base.values.has(key) && fragments.windows.has(key) && fragments.windows.get(key) !== base.values.get(key)) {
        errors.push(`${prefix}: 源 Manifest 的 ${key} 与 platform/windows.toml 不一致（源 Manifest 必须保持为 Windows 包清单）`);
      }
    }
    const entrypointStems = {};
    for (const osName of PLUGIN_OS) {
      const supported = fragments[osName].get('supported_os');
      if (supported !== undefined && supported.replace(/\s+/g, '') !== `["${osName}"]`) {
        errors.push(`${prefix}: platform/${osName}.toml 的 supported_os 应为 ["${osName}"]（实际 ${supported}）`);
      }
      const rawEntry = fragments[osName].get('entrypoint');
      if (rawEntry === undefined) continue;
      const entry = unquoteTomlString(rawEntry);
      if (!entry || !entry.startsWith('bin/') || entry.includes('..') || entry.includes('\\')) {
        errors.push(`${prefix}: platform/${osName}.toml 的 entrypoint 非法：${rawEntry}`);
        continue;
      }
      if (osName === 'windows') {
        if (!entry.endsWith('.exe')) errors.push(`${prefix}: platform/windows.toml 的 entrypoint 必须以 .exe 结尾`);
        entrypointStems[osName] = entry.replace(/\.exe$/, '');
      } else {
        if (entry.endsWith('.exe')) errors.push(`${prefix}: platform/${osName}.toml 的 entrypoint 不应带 .exe`);
        entrypointStems[osName] = entry;
      }
    }
    if (entrypointStems.windows && (entrypointStems.linux !== entrypointStems.windows || entrypointStems.macos !== entrypointStems.windows)) {
      errors.push(`${prefix}: 各平台 entrypoint 除 .exe 后缀外必须一致（${entrypointStems.windows} / ${entrypointStems.linux} / ${entrypointStems.macos}）`);
    }
  }
  if (checked === 0) errors.push('plugins/ 下未发现带 plugin/mhop-plugin.toml 的内置插件');
  return errors;
}

function globToRegex(glob) {
  let out = '^';
  for (let i = 0; i < glob.length; i += 1) {
    const c = glob[i];
    if (c === '*') {
      if (glob[i + 1] === '*') {
        if (glob[i + 2] === '/') {
          out += '(?:.*/)?';
          i += 2;
        } else {
          out += '.*';
          i += 1;
        }
      } else {
        out += '[^/]*';
      }
    } else if (c === '?') {
      out += '[^/]';
    } else {
      out += c.replace(/[.+^${}()|[\]\\]/g, '\\$&');
    }
  }
  return new RegExp(`${out}$`, 'i');
}

export function validatePlatformMatrix(repoDir = DEFAULT_REPO) {
  const errors = [];
  const impactPath = join(repoDir, 'tools', 'platform-impact.json');
  if (!existsSync(impactPath)) return ['缺少 tools/platform-impact.json'];
  let impact;
  try {
    impact = JSON.parse(readFileSync(impactPath, 'utf8'));
  } catch (error) {
    return [`tools/platform-impact.json 解析失败：${error.message}`];
  }

  if (impact.schema_version !== 1) errors.push('platform-impact.json: schema_version 必须为 1');
  const matrixDoc = impact.matrix_doc;
  if (!matrixDoc || !existsSync(join(repoDir, matrixDoc))) {
    errors.push(`platform-impact.json: matrix_doc 不存在：${matrixDoc}`);
  }
  const docText = matrixDoc && existsSync(join(repoDir, matrixDoc))
    ? readFileSync(join(repoDir, matrixDoc), 'utf8')
    : '';

  const platforms = impact.platforms || {};
  const platformIds = Object.keys(platforms);
  if (platformIds.length === 0) errors.push('platform-impact.json: platforms 为空');
  for (const [id, meta] of Object.entries(platforms)) {
    if (!meta.label) errors.push(`platforms.${id}: 缺少 label`);
    if (!KNOWN_TIERS.has(meta.tier)) errors.push(`platforms.${id}: tier 非法（${meta.tier}）`);
    if (!meta.ci) errors.push(`platforms.${id}: 缺少 ci 说明`);
    if (!meta.release) errors.push(`platforms.${id}: 缺少 release 说明`);
    if (meta.label && docText && !docText.includes(meta.label)) {
      errors.push(`docs 矩阵缺少平台标签：${meta.label}`);
    }
  }
  for (const id of (impact.fallback_platforms || [])) {
    if (!platformIds.includes(id)) errors.push(`fallback_platforms 引用了未定义平台：${id}`);
  }

  const crossChecks = impact.cross_checks || {};
  for (const [id, cc] of Object.entries(crossChecks)) {
    if (!cc.label) errors.push(`cross_checks.${id}: 缺少 label`);
    if (!KNOWN_REQUIRES.has(cc.requires)) errors.push(`cross_checks.${id}: requires 非法（${cc.requires}）`);
    if (!cc.target) errors.push(`cross_checks.${id}: 缺少 target`);
    if (!Array.isArray(cc.args) || cc.args.length === 0) errors.push(`cross_checks.${id}: args 为空`);
    if (!Array.isArray(cc.hosts) || cc.hosts.length === 0 || cc.hosts.some((h) => !KNOWN_HOSTS.has(h))) {
      errors.push(`cross_checks.${id}: hosts 非法`);
    }
    if (!cc.cwd || !existsSync(join(repoDir, cc.cwd))) {
      errors.push(`cross_checks.${id}: cwd 不存在（${cc.cwd}）`);
    }
    if (cc.requires === 'zig-linux-cross' && !cc.zig_target) {
      errors.push(`cross_checks.${id}: 缺少 zig_target`);
    }
  }

  const seenRuleIds = new Set();
  const rules = Array.isArray(impact.rules) ? impact.rules : [];
  if (rules.length === 0) errors.push('platform-impact.json: rules 为空');
  for (const rule of rules) {
    if (!rule.id || seenRuleIds.has(rule.id)) errors.push(`rules: 缺少 id 或重复（${rule.id}）`);
    seenRuleIds.add(rule.id);
    if (!Array.isArray(rule.paths) || rule.paths.length === 0) errors.push(`rules.${rule.id}: paths 为空`);
    if (!Array.isArray(rule.platforms) || rule.platforms.length === 0) errors.push(`rules.${rule.id}: platforms 为空`);
    for (const p of (rule.platforms || [])) {
      if (!platformIds.includes(p)) errors.push(`rules.${rule.id}: 引用了未定义平台 ${p}`);
    }
    for (const cc of (rule.cross_checks || [])) {
      if (!crossChecks[cc]) errors.push(`rules.${rule.id}: 引用了未定义交叉检查 ${cc}`);
    }
  }

  const probes = [
    ['crates/mobihop-node/src/lib.rs', 'core-shared'],
    ['crates/mobihop-cli/src/main.rs', 'host-tools'],
    ['crates/mhop-android/src/lib.rs', 'android-bridge'],
    ['crates/mhop-desktop/src/main.rs', 'desktop'],
    ['plugins/remote-desktop/companion/src/lib.rs', 'plugin-remote-desktop'],
    ['plugins/remote-desktop/plugin/platform/linux.toml', 'plugin-remote-desktop'],
    ['tools/render-plugin-manifest.sh', 'plugin-platform-manifests'],
    ['tools/render-plugin-manifest.ps1', 'plugin-platform-manifests'],
    ['ui/src/main.tsx', 'web-ui'],
    ['docs/PLATFORM_MATRIX.md', 'docs-and-rules'],
    ['tools/platform-impact.json', 'ci-and-gates'],
  ];
  for (const [probe, expectedRule] of probes) {
    const matched = rules
      .filter((r) => (r.paths || []).some((p) => globToRegex(p).test(probe)))
      .map((r) => r.id);
    if (!matched.includes(expectedRule)) {
      errors.push(`影响映射未覆盖关键路径：${probe}（期望规则 ${expectedRule}，实际 ${matched.join(',') || '无'}）`);
    }
  }

  errors.push(...validatePluginPlatformManifests(repoDir));

  return errors;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const errors = validatePlatformMatrix();
  if (errors.length) {
    console.error(`平台矩阵校验失败（${errors.length} 项）：`);
    for (const error of errors) console.error(`  - ${error}`);
    process.exit(1);
  }
  console.log('✓ 平台矩阵校验通过：platform-impact.json 结构与引用有效，docs/PLATFORM_MATRIX.md 覆盖全部平台标签，内置插件分平台 Manifest 片段一致');
}
