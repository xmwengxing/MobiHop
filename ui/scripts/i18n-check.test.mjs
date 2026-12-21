/**
 * i18n 契约与字典完整性检查（Phase 1）。
 *
 * 运行：node --experimental-strip-types --test scripts/i18n-check.test.mjs
 */
import assert from 'node:assert/strict';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import {
  formatDateTime,
  formatNumber,
  formatTime,
  interpolate,
  makeModuleTranslator,
  normalizeLocaleTag,
  resolveLocale,
  systemLocale,
} from '../src/i18n/core.ts';

const uiRoot = new URL('../', import.meta.url);
const localeZhDir = new URL('../src/i18n/locales/zh-CN/', import.meta.url);
const localeEnDir = new URL('../src/i18n/locales/en-US/', import.meta.url);

function extractPlaceholders(text) {
  const hits = new Set();
  for (const match of String(text).matchAll(/\{([A-Za-z0-9_.-]+)\}/g)) {
    hits.add(match[1]);
  }
  return [...hits].sort();
}

test('core: locale 规范化、系统语言检测与 D3 回退 en-US', () => {
  assert.equal(normalizeLocaleTag('zh'), 'zh-CN');
  assert.equal(normalizeLocaleTag('zh-CN'), 'zh-CN');
  assert.equal(normalizeLocaleTag('zh-TW'), 'zh-CN');
  assert.equal(normalizeLocaleTag('en'), 'en-US');
  assert.equal(normalizeLocaleTag('en-GB'), 'en-US');
  assert.equal(normalizeLocaleTag('fr-FR'), null);
  assert.equal(normalizeLocaleTag(''), null);

  assert.equal(systemLocale({ languages: ['zh-Hans-CN', 'en-US'] }), 'zh-CN');
  assert.equal(systemLocale({ language: 'en-GB' }), 'en-US');
  assert.equal(systemLocale({ language: 'ja-JP' }), 'en-US');
  assert.equal(systemLocale({}), 'en-US');

  assert.equal(resolveLocale('zh-CN', { language: 'en-US' }), 'zh-CN');
  assert.equal(resolveLocale('en-US', { language: 'zh-CN' }), 'en-US');
  assert.equal(resolveLocale('system', { language: 'zh-CN' }), 'zh-CN');
  assert.equal(resolveLocale('system', { language: 'de-DE' }), 'en-US');
});

test('core: 插值、模块翻译器与格式化函数', () => {
  assert.equal(interpolate('你好 {name}，共 {count} 台', { name: 'A', count: 3 }), '你好 A，共 3 台');
  assert.equal(interpolate('keep {missing}', {}), 'keep {missing}');

  const tr = makeModuleTranslator({ greeting: '你好 {n}' }, { greeting: 'Hello {n}' });
  assert.equal(tr('greeting', { n: 'MobiHop' }, 'zh-CN'), '你好 MobiHop');
  assert.equal(tr('greeting', { n: 'MobiHop' }, 'en-US'), 'Hello MobiHop');

  assert.equal(formatDateTime(null, undefined, 'en-US'), '—');
  assert.equal(formatTime(undefined, undefined, 'zh-CN'), '—');
  assert.equal(formatNumber(Number.NaN, undefined, 'en-US'), '—');
  assert.ok(formatDateTime(1735689600000, undefined, 'en-US').includes('2025'));
  assert.ok(formatNumber(12345, undefined, 'en-US').includes('12,345'));
});

test('locales: zh-CN 与 en-US 模块、键集合、占位符与非空约束 100% 对齐', async () => {
  const zhFiles = readdirSync(localeZhDir).filter((name) => name.endsWith('.ts')).sort();
  const enFiles = readdirSync(localeEnDir).filter((name) => name.endsWith('.ts')).sort();
  assert.deepEqual(enFiles, zhFiles, 'zh-CN 与 en-US 字典文件清单必须一致');
  assert.ok(zhFiles.length >= 2, '至少应包含 common 与 nav 字典');

  const ALLOWED_CJK_IN_EN = new Set(['common.language.zhCN']);
  let totalKeys = 0;

  for (const file of zhFiles) {
    const zhMod = await import(new URL(file, localeZhDir).href);
    const enMod = await import(new URL(file, localeEnDir).href);
    const zhDict = Object.values(zhMod).find((val) => val && typeof val === 'object');
    const enDict = Object.values(enMod).find((val) => val && typeof val === 'object');
    assert.ok(zhDict && enDict, `${file}: 未导出字典对象`);

    const zhKeys = Object.keys(zhDict).sort();
    const enKeys = Object.keys(enDict).sort();
    assert.deepEqual(enKeys, zhKeys, `${file}: en-US 与 zh-CN 键集合不一致`);

    for (const key of zhKeys) {
      totalKeys += 1;
      const zhVal = zhDict[key];
      const enVal = enDict[key];
      assert.equal(typeof zhVal, 'string', `${file}:${key} zh-CN 不是字符串`);
      assert.equal(typeof enVal, 'string', `${file}:${key} en-US 不是字符串`);
      assert.ok(zhVal.trim().length > 0, `${file}:${key} zh-CN 为空`);
      assert.ok(enVal.trim().length > 0, `${file}:${key} en-US 为空`);
      assert.deepEqual(
        extractPlaceholders(enVal),
        extractPlaceholders(zhVal),
        `${file}:${key} 占位符不一致（zh="${zhVal}" en="${enVal}"）`,
      );
      if (!ALLOWED_CJK_IN_EN.has(key)) {
        assert.ok(
          !/[\u4e00-\u9fff]/.test(enVal),
          `${file}:${key} en-US 仍含中文字符: ${enVal}`,
        );
      }
    }
  }
  assert.ok(totalKeys >= 100, `字典键数量异常偏少: ${totalKeys}`);
});

test('source: 不再硬编码 zh-CN 到日期/时间/数字格式化调用', () => {
  const offenders = [];
  const walk = (dir) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = join(dir, entry.name);
      if (entry.isDirectory()) {
        if (entry.name === 'mock' || entry.name === 'locales') continue;
        walk(full);
        continue;
      }
      if (!/\.(ts|tsx)$/.test(entry.name) || /\.test\./.test(entry.name)) continue;
      const text = readFileSync(full, 'utf8');
      const lines = text.split(/\r?\n/);
      lines.forEach((line, idx) => {
        if (/^\s*(\/\/|\*|\/\*)/.test(line)) return;
        if (/(toLocale(?:Date|Time)?String|Intl\.(?:DateTime|Number)Format)\(\s*['"]zh-CN['"]/.test(line)) {
          offenders.push(`${full}:${idx + 1}: ${line.trim()}`);
        }
      });
    }
  };
  const srcPath = uiRoot.pathname.replace(/^\/([A-Za-z]:)/, '$1');
  const rootDir = join(decodeURIComponent(srcPath), 'src');
  assert.ok(existsSync(rootDir));
  walk(rootDir);
  assert.deepEqual(offenders, [], `存在硬编码 zh-CN 的格式化调用:\n${offenders.join('\n')}`);
});
