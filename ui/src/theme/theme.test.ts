/**
 * 主题模块纯逻辑单测（node:test，无浏览器）。
 *
 * 覆盖：选择读取 / 写入、跟随系统解析、非法值回落、存储不可用降级、
 * 以及「跟随系统时订阅、显式档不订阅」的边界。
 *
 * 运行：`cd ui && node --experimental-strip-types --test src/theme/theme.test.ts`
 */

import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  THEME_ATTRIBUTE,
  THEME_STORAGE_KEY,
  applyTheme,
  initTheme,
  readAppliedTheme,
  readThemeMode,
  readThemeToken,
  resolveTheme,
  subscribeSystemTheme,
  systemTheme,
  writeThemeMode,
  type MediaQueryLike,
  type ThemeWindowLike,
} from './theme.ts';

/** 假 localStorage：可模拟「存储抛错」（隐私模式 / 禁用存储）。 */
function installStorage(options: { throwOnAccess?: boolean } = {}) {
  const values = new Map<string, string>();
  const original = Object.getOwnPropertyDescriptor(globalThis, 'localStorage');
  const store = {
    getItem: (key: string) => values.get(key) ?? null,
    setItem: (key: string, value: string) => {
      values.set(key, value);
    },
    removeItem: (key: string) => {
      values.delete(key);
    },
  };
  Object.defineProperty(globalThis, 'localStorage', {
    configurable: true,
    get: () => {
      if (options.throwOnAccess) throw new Error('storage disabled');
      return store;
    },
  });
  return {
    values,
    restore: () => {
      if (original) Object.defineProperty(globalThis, 'localStorage', original);
      else delete (globalThis as unknown as { localStorage?: unknown }).localStorage;
    },
  };
}

/** 假 matchMedia：记录订阅，支持手动触发变化。 */
function makeWindow(light: boolean) {
  const listeners = new Set<(event: { matches: boolean }) => void>();
  const media: MediaQueryLike = {
    get matches() {
      return light;
    },
    addEventListener: (_type, listener) => {
      listeners.add(listener);
    },
    removeEventListener: (_type, listener) => {
      listeners.delete(listener);
    },
  };
  const win: ThemeWindowLike = { matchMedia: () => media };
  return {
    win,
    listenerCount: () => listeners.size,
    fire: (nextLight: boolean) => {
      light = nextLight;
      for (const listener of [...listeners]) listener({ matches: nextLight });
    },
  };
}

test('默认跟随系统：未选择时读系统偏好', () => {
  const storage = installStorage();
  try {
    assert.equal(readThemeMode(), 'system');
    assert.equal(resolveTheme('system', makeWindow(true).win), 'light');
    assert.equal(resolveTheme('system', makeWindow(false).win), 'dark');
    // 显式档不理会系统。
    assert.equal(resolveTheme('light', makeWindow(false).win), 'light');
    assert.equal(resolveTheme('dark', makeWindow(true).win), 'dark');
  } finally {
    storage.restore();
  }
});

test('选择写入 localStorage，system 等价于清除', () => {
  const storage = installStorage();
  try {
    writeThemeMode('light');
    assert.equal(storage.values.get(THEME_STORAGE_KEY), 'light');
    assert.equal(readThemeMode(), 'light');
    writeThemeMode('dark');
    assert.equal(readThemeMode(), 'dark');
    // 回到「跟随系统」必须删键，而不是写字符串 'system'（否则无法区分「没选过」）。
    writeThemeMode('system');
    assert.equal(storage.values.has(THEME_STORAGE_KEY), false);
    assert.equal(readThemeMode(), 'system');
  } finally {
    storage.restore();
  }
});

test('非法值一律回落 system，不猜', () => {
  const storage = installStorage();
  try {
    for (const bad of ['', 'blue', 'light;dark', 'null', 'undefined', 'light dark']) {
      storage.values.set(THEME_STORAGE_KEY, bad);
      assert.equal(readThemeMode(), 'system', `非法值 ${JSON.stringify(bad)} 必须回落 system`);
    }
    // 大小写与首尾空格是**合法**输入（用户手改 localStorage 的常见形态），必须被接受。
    for (const [raw, expected] of [['DARK ', 'dark'], [' Light', 'light'], ['SYSTEM', 'system']] as const) {
      storage.values.set(THEME_STORAGE_KEY, raw);
      assert.equal(readThemeMode(), expected, `${JSON.stringify(raw)} 应解析为 ${expected}`);
    }
  } finally {
    storage.restore();
  }
});

test('存储不可用时静默降级为跟随系统，不抛错', () => {
  const storage = installStorage({ throwOnAccess: true });
  try {
    assert.equal(readThemeMode(), 'system');
    assert.doesNotThrow(() => writeThemeMode('light'));
    assert.equal(resolveTheme(readThemeMode(), makeWindow(true).win), 'light');
  } finally {
    storage.restore();
  }
});

test('matchMedia 不可用时回落深色（与历史默认一致）', () => {
  assert.equal(systemTheme(null), 'dark');
  assert.equal(systemTheme({}), 'dark');
  // matchMedia 抛错也不能让页面崩。
  const throwing: ThemeWindowLike = {
    matchMedia: () => {
      throw new Error('unsupported');
    },
  };
  assert.equal(systemTheme(throwing), 'dark');
});

test('applyTheme 只写 data-theme 属性，不动 class', () => {
  const written: Array<[string, string]> = [];
  const root = {
    setAttribute: (name: string, value: string) => {
      written.push([name, value]);
    },
  };
  applyTheme('light', root);
  assert.deepEqual(written, [[THEME_ATTRIBUTE, 'light']]);
  applyTheme('dark', root);
  assert.deepEqual(written[1], [THEME_ATTRIBUTE, 'dark']);
});

test('initTheme：读选择 → 解析 → 写根元素，返回解析结果', () => {
  const storage = installStorage();
  try {
    // 未选择时跟随系统：系统为浅色 ⇒ 解析为 light。
    assert.equal(initTheme(makeWindow(true).win), 'light');
    assert.equal(initTheme(makeWindow(false).win), 'dark');
    // 显式选择优先于系统。
    writeThemeMode('light');
    assert.equal(initTheme(makeWindow(false).win), 'light');
    writeThemeMode('dark');
    assert.equal(initTheme(makeWindow(true).win), 'dark');
  } finally {
    storage.restore();
  }
});

test('subscribeSystemTheme：订阅系统变化并可取消', () => {
  const fake = makeWindow(false);
  const seen: string[] = [];
  const unsubscribe = subscribeSystemTheme((resolved) => seen.push(resolved), fake.win);
  assert.equal(fake.listenerCount(), 1);
  fake.fire(true);
  fake.fire(false);
  assert.deepEqual(seen, ['light', 'dark']);
  unsubscribe();
  assert.equal(fake.listenerCount(), 0);
  fake.fire(true);
  assert.deepEqual(seen, ['light', 'dark'], '取消后不应再收到通知');
});

test('subscribeSystemTheme：matchMedia 缺失时返回空取消函数', () => {
  let called = false;
  const unsubscribe = subscribeSystemTheme(() => {
    called = true;
  }, null);
  assert.doesNotThrow(() => unsubscribe());
  assert.equal(called, false);
});

test('readThemeToken：读不到时回落给定值（不返回空串）', () => {
  // node 环境没有 document / getComputedStyle。
  assert.equal(readThemeToken('--mhop-canvas-grid', 'fallback'), 'fallback');
  assert.equal(readThemeToken('', 'fallback'), 'fallback');
});

test('readAppliedTheme：优先读取根元素 data-theme，缺失/非法时回落解析偏好', () => {
  const storage = installStorage();
  const originalDocument = Object.getOwnPropertyDescriptor(globalThis, 'document');
  let attr: string | null = 'light';
  Object.defineProperty(globalThis, 'document', {
    configurable: true,
    value: { documentElement: { getAttribute: () => attr } },
  });
  try {
    assert.equal(readAppliedTheme(), 'light');
    attr = 'dark';
    assert.equal(readAppliedTheme(), 'dark');
    // 属性缺失或非法时不瞎猜，回落用户选择/默认深色。
    attr = null;
    assert.equal(readAppliedTheme(), 'dark');
    attr = 'blue';
    writeThemeMode('light');
    assert.equal(readAppliedTheme(), 'light');
  } finally {
    if (originalDocument) Object.defineProperty(globalThis, 'document', originalDocument);
    else delete (globalThis as unknown as { document?: unknown }).document;
    storage.restore();
  }
});
