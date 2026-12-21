/**
 * 交叉校验脚本：纯 JS SHA-256 与 Node 原生 `crypto` 逐字节比对。
 *
 * 目的：保证前端降级路径的摘要与 **Rust 侧 `mhop_rpc::auth::token_digest`**
 * （用 `sha2` crate）完全一致 —— 二者都遵循 FIPS 180-4，
 * 且都把 Token 按 **UTF-8** 编码后取十六进制摘要。
 *
 * 用法：node --experimental-strip-types scripts/sha256-crosscheck.mjs
 */
import crypto from 'node:crypto';
import { sha256Hex } from '../src/api/sha256.ts';

const cases = [
  '',
  'abc',
  'a'.repeat(55),
  'a'.repeat(56),
  'a'.repeat(63),
  'a'.repeat(64),
  'a'.repeat(65),
  'a'.repeat(1000),
  'a'.repeat(1_000_000),
  '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
  '测试令牌-中文-🎉',
  'token with spaces & symbols!@#$%^&*()',
];

let failed = 0;
for (const input of cases) {
  const expected = crypto.createHash('sha256').update(input, 'utf8').digest('hex');
  const actual = sha256Hex(input);
  const ok = expected === actual;
  if (!ok) failed += 1;
  console.log(`${ok ? '✓' : '✗'} len=${String(input.length).padStart(7)} ${actual}`);
  if (!ok) console.log(`   node: ${expected}`);
}

console.log(failed === 0 ? `\n✅ ${cases.length} 个用例与 Node 原生 crypto 完全一致` : `\n❌ ${failed} 个用例不一致`);
process.exit(failed === 0 ? 0 : 1);
