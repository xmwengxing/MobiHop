#!/usr/bin/env node
/**
 * 平台矩阵一致性校验：
 *  1. tools/platform-impact.json 结构、枚举与引用有效
 *  2. docs/PLATFORM_MATRIX.md 存在且覆盖全部平台标签
 *  3. 每条规则的 platforms / cross_checks 均已在真源中定义
 *  4. 关键路径必须命中预期规则（防止新代码静默落到 fallback）
 *  5. 交叉检查的 requires / hosts / cwd / args 完整有效
 *
 * 用法：node scripts/check-platform-matrix.mjs
 * 同时被 scripts/check-docs.mjs 引用（validatePlatformMatrix）。
 */
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const DEFAULT_REPO = resolve(HERE, '..');
const KNOWN_REQUIRES = new Set(['android-ndk', 'msvc-arm64', 'zig-linux-cross']);
const KNOWN_HOSTS = new Set(['windows', 'linux', 'macos']);
const KNOWN_TIERS = new Set(['A', 'B', 'C']);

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

  return errors;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const errors = validatePlatformMatrix();
  if (errors.length) {
    console.error(`平台矩阵校验失败（${errors.length} 项）：`);
    for (const error of errors) console.error(`  - ${error}`);
    process.exit(1);
  }
  console.log('✓ 平台矩阵校验通过：platform-impact.json 结构与引用有效，docs/PLATFORM_MATRIX.md 覆盖全部平台标签与关键路径映射');
}
