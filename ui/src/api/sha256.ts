/**
 * 纯 JavaScript SHA-256 实现（无依赖降级路径）。
 *
 * ## 为什么需要它
 *
 * WebSocket 鉴权需要 Token 的 SHA-256 摘要（浏览器 `WebSocket` 无法自定义请求头，
 * 只能走 `?token=<摘要>` 查询参数；Rust 侧 `mhop_rpc::auth::token_digest` 只接受
 * 摘要，**明文 Token 绝不进 URL**）。
 *
 * 浏览器原生实现是 `crypto.subtle.digest()`，但它**仅在安全上下文可用**：
 * - `https://…` → 可用
 * - `http://127.0.0.1` / `http://localhost` → 可用（浏览器把回环地址视为可信来源）
 * - `http://192.168.1.10:19900`（局域网 IP + 明文 HTTP）→ **不可用**
 *
 * 当 `mhopd` 监听局域网地址且未启用 TLS 时，原生实现会失效 → 摘要算不出来 →
 * WS 握手 401。本模块提供纯 JS 兜底，使**局域网 HTTP 场景也能正常鉴权**。
 *
 * ## 算法
 *
 * 标准 FIPS 180-4 SHA-256：
 * - 填充：追加 `0x80`，补 `0x00` 至长度 ≡ 56 (mod 64)，最后 8 字节写入**大端**比特长度；
 * - 分块：每 64 字节一组，做 64 轮压缩；
 * - 常量与初始向量与规范一致。
 *
 * 实现参考 FIPS 180-4 §6.2，用 32 位无符号整数数组保存状态。
 * 对 32 字节（Token 长度）输入完全够用；本实现对任意长度输入都正确。
 */

/** SHA-256 初始哈希值（H0..H7，FIPS 180-4 §5.3.3）。 */
const INITIAL_HASH = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);

/** 轮常量 K（前 64 个 32 位整数，FIPS 180-4 §4.2.2）。 */
const K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

/** 32 位无符号右移。 */
function rotr(x: number, n: number): number {
  return (x >>> n) | (x << (32 - n));
}

/**
 * 计算字节数组的 SHA-256 摘要。
 *
 * @param bytes 输入字节
 * @returns 32 字节摘要
 */
export function sha256Bytes(bytes: Uint8Array): Uint8Array {
  // 1) 填充：0x80 + 0x00… + 8 字节大端比特长度
  //
  //    总长度需满足 `len + 1(0x80) + k(0x00) + 8(长度) ≡ 0 (mod 64)`。
  //    即 `total = ceil((len + 9) / 64) * 64`。
  //
  //    ⚠️ 注意不能用 `((len + 9) >> 6 + 1) << 6`：当 `len + 9` 恰好是 64 的倍数
  //    （例如 len = 55）时该式会**多填一整块**，导致摘要错误。
  //    这里用等价但正确的 `((len + 8) >> 6) + 1) << 6`（等价于 ceil((len+9)/64)*64）。
  const bitLenHi = Math.floor((bytes.length / 0x20000000) >>> 0); // len * 8 / 2^32
  const bitLenLo = (bytes.length << 3) >>> 0;
  const paddedLength = (((bytes.length + 8) >> 6) + 1) << 6;
  const padded = new Uint8Array(paddedLength);
  padded.set(bytes);
  padded[bytes.length] = 0x80;
  const view = new DataView(padded.buffer);
  view.setUint32(paddedLength - 8, bitLenHi, false);
  view.setUint32(paddedLength - 4, bitLenLo, false);

  // 2) 初始化状态
  const h = new Uint32Array(INITIAL_HASH);

  // 3) 分块压缩
  const w = new Uint32Array(64);
  for (let offset = 0; offset < paddedLength; offset += 64) {
    // 消息调度
    for (let i = 0; i < 16; i += 1) {
      w[i] = view.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i += 1) {
      const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }

    // 工作变量
    let a = h[0];
    let b = h[1];
    let c = h[2];
    let d = h[3];
    let e = h[4];
    let f = h[5];
    let g = h[6];
    let hh = h[7];

    // 64 轮压缩
    for (let i = 0; i < 64; i += 1) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (hh + S1 + ch + K[i] + w[i]) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;

      hh = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    // 4) 累加到状态
    h[0] = (h[0] + a) >>> 0;
    h[1] = (h[1] + b) >>> 0;
    h[2] = (h[2] + c) >>> 0;
    h[3] = (h[3] + d) >>> 0;
    h[4] = (h[4] + e) >>> 0;
    h[5] = (h[5] + f) >>> 0;
    h[6] = (h[6] + g) >>> 0;
    h[7] = (h[7] + hh) >>> 0;
  }

  // 5) 输出（大端）
  const out = new Uint8Array(32);
  const outView = new DataView(out.buffer);
  for (let i = 0; i < 8; i += 1) {
    outView.setUint32(i * 4, h[i], false);
  }
  return out;
}

/** 把字节数组转成小写十六进制字符串。 */
export function toHex(bytes: Uint8Array): string {
  let s = '';
  for (let i = 0; i < bytes.length; i += 1) {
    s += bytes[i].toString(16).padStart(2, '0');
  }
  return s;
}

/**
 * 计算字符串的 SHA-256 十六进制摘要（UTF-8 编码）。
 *
 * @param text 待摘要的文本
 * @returns 小写十六进制摘要（64 个字符）
 */
export function sha256Hex(text: string): string {
  const bytes = new TextEncoder().encode(text);
  return toHex(sha256Bytes(bytes));
}
