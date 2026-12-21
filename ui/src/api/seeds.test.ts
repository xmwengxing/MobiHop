/**
 * `seeds.ts` 纯逻辑单测（node --experimental-strip-types，无浏览器依赖）。
 *
 * 钉住 ISS-P1-14 的回归契约：手动新增 Seed **必须并入**原有列表，不得覆盖。
 * 运行：node --experimental-strip-types src/api/seeds.test.ts
 */

import { appendSeed, type SeedSpec } from './seeds.ts';

function assert(cond: boolean, msg: string): void {
  if (!cond) throw new Error(`FAIL: ${msg}`);
}

const a: SeedSpec = { addr: '203.0.113.10:51820', nodeId: 'aaaaaaaaaaaaaaaa' };
const b: SeedSpec = { addr: '198.51.100.7:51820', nodeId: 'bbbbbbbbbbbbbbbb' };

// 新增：保留原有两条，新条目追加在末尾。
const merged = appendSeed([a, b], '192.0.2.9:51820', 'cccccccccccccccc');
assert(merged.added === 1 && merged.duplicates === 0, '新增条目计数正确');
assert(merged.seeds.length === 3, '原有 Seed 全部保留（ISS-P1-14）');
assert(merged.seeds[0] === a && merged.seeds[1] === b, '原顺序不变');
assert(merged.seeds[2].addr === '192.0.2.9:51820', '新条目在末尾');

// 完全重复：不追加、不覆盖。
const dup = appendSeed([a, b], ' 203.0.113.10:51820 ', 'AAAAAAAAAAAAAAAA');
assert(dup.added === 0 && dup.duplicates === 1, '重复输入被跳过（大小写/空白不敏感）');
assert(dup.seeds.length === 2 && dup.seeds[0] === a && dup.seeds[1] === b, '重复时不改动列表');

// 空列表：直接追加。
const first = appendSeed([], '203.0.113.10:51820', 'aaaaaaaaaaaaaaaa');
assert(first.added === 1 && first.seeds.length === 1, '空列表可新增第一条');

// 原有元素是完整形状（含可选字段）时，保留其余字段。
const full = { ...a, identityPubkey: null as string | null, wsOnly: false };
const kept = appendSeed([full], '198.51.100.7:51820', 'bbbbbbbbbbbbbbbb');
assert((kept.seeds[0] as SeedSpec & { wsOnly?: boolean }).wsOnly === false, '原有 Seed 的附加字段不丢失');

console.log('seeds pure-logic tests: 4 passed');
