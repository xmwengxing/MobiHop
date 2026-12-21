/**
 * SHA-256 已知向量自检（Known-Answer Test）。
 *
 * 本项目不引入测试框架（保持零重依赖），因此把向量写成**可直接执行**的自检：
 *
 * ```bash
 * # 方式一：Node 直接跑（需先编译或用 tsx）
 * node --experimental-strip-types src/api/sha256.test.ts
 *
 * # 方式二：构建后在浏览器控制台
 * import { runSha256SelfTest } from './api/sha256.test';
 * runSha256SelfTest();
 * ```
 *
 * 向量取自 FIPS 180-4 / NIST CAVP 的公开 SHA-256 标准测试值，
 * 与 Python `hashlib.sha256`、Rust `sha2` crate 的输出一致。
 *
 * 关键向量：`sha256("abc") = ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad`
 * （Rust 侧 `mhop_rpc::auth::token_digest` 用的是同一算法，前端摘要必须与之一致）
 */

import { sha256Hex, toHex, sha256Bytes } from './sha256.ts';

/** 一条测试向量。 */
interface Vector {
  /** 输入。 */
  input: string;
  /** 期望的十六进制摘要。 */
  expected: string;
  /** 用例说明。 */
  label: string;
}

/** 已知答案测试向量集。 */
export const SHA256_VECTORS: Vector[] = [
  {
    input: '',
    expected: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    label: '空字符串',
  },
  {
    input: 'abc',
    expected: 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
    label: '经典单块向量 "abc"',
  },
  {
    input:
      'abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq',
    expected: '248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1',
    label: '双块向量（56 字节）',
  },
  {
    input: 'a'.repeat(1_000_000),
    expected: 'cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0',
    label: '一百万个 "a"（跨多块 + 长度溢出路径）',
  },
  {
    // MobiHop 真实 Token 形态：32 字节随机 hex（64 个十六进制字符）
    input: '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
    expected: 'a8ae6e6ee929abea3afcfc5258c8ccd6f85273e0d4626d26c7279f3250f77c8e',
    label: '32 字节 hex Token（与 mhop-rpc 的 token 形态一致）',
  },
];

/**
 * 运行全部已知向量自检。
 *
 * @returns 是否全部通过；失败时在控制台打印期望值与实际值
 */
export function runSha256SelfTest(): boolean {
  let passed = true;
  for (const v of SHA256_VECTORS) {
    const actual = sha256Hex(v.input);
    if (actual === v.expected) {
      console.info(`✓ sha256(${v.label}) = ${actual}`);
    } else {
      passed = false;
      console.error(
        `✗ sha256(${v.label})\n  期望: ${v.expected}\n  实际: ${actual}`,
      );
    }
  }
  return passed;
}

/**
 * 校验一百万 "a" 向量（较慢，单独提供）。
 *
 * 该向量能覆盖「长度字段跨多块」与「比特长度高位」路径，
 * 是判断实现是否正确的关键用例之一。
 */
export function runLongVectorSelfTest(): boolean {
  const v = SHA256_VECTORS.find((x) => x.input.length === 1_000_000);
  if (!v) return true;
  const actual = sha256Hex(v.input);
  const ok = actual === v.expected;
  if (!ok) {
    console.error(`✗ sha256(百万 "a")\n  期望: ${v.expected}\n  实际: ${actual}`);
  }
  return ok;
}

/* ------------------------------------------------------------------ */
/* 直接执行时的自检入口                                                 */
/* ------------------------------------------------------------------ */

// 便于 `node --experimental-strip-types src/api/sha256.test.ts` 直接运行。
if (typeof process !== 'undefined' && process.argv?.[1]?.includes('sha256.test')) {
  const ok = runSha256SelfTest() && runLongVectorSelfTest();
  console.info(ok ? '✅ 全部 SHA-256 已知向量通过' : '❌ 存在失败的向量');
  // 字节级自检：空输入的原始摘要字节数应为 32。
  console.info(`字节摘要长度 = ${sha256Bytes(new TextEncoder().encode('abc')).length}`);
  console.info(`十六进制样例 = ${toHex(sha256Bytes(new TextEncoder().encode('abc')))}`);
}
