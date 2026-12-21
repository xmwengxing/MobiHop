/**
 * Token 摘要工具（与 Rust 侧 `mhop_rpc::auth::token_digest` 对齐）。
 *
 * ## 背景
 *
 * 浏览器 `WebSocket` 无法自定义请求头，只能通过 URL 查询参数传参。
 * Rust 侧**不接受明文 Token** 进 URL（避免明文进入访问日志 / 代理日志），
 * 只接受 Token 的 **SHA-256 十六进制摘要**：
 *
 * ```text
 * digest = hex(sha256(token_utf8_bytes))
 * ```
 *
 * ## 两级实现
 *
 * 1. **原生路径**：`crypto.subtle.digest('SHA-256', …)` —— 快、平台原生。
 *    但 `crypto.subtle` **仅在安全上下文可用**：
 *    - `https://…` → 可用
 *    - `http://127.0.0.1` / `http://localhost` → 可用（浏览器把回环地址视为可信来源）
 *    - `http://192.168.1.10:19900`（局域网 IP + 明文 HTTP）→ **不可用**
 *
 * 2. **降级路径**：`src/api/sha256.ts` 的纯 JS 实现（零依赖，FIPS 180-4）。
 *    当 `mhopd` 监听局域网地址且未启用 TLS 时，原生实现失效 →
 *    摘要算不出来 → WS 握手 401。纯 JS 兜底让**局域网 HTTP 场景也能正常鉴权**。
 *
 * 两条路径的输出**逐字节一致**（已用 Node 原生 `crypto` 与 Rust `sha2` crate
 * 交叉验证，见 `scripts/sha256-crosscheck.mjs` 与 `src/api/sha256.test.ts`）。
 */

import { sha256Hex } from './sha256.ts';

/**
 * 计算 Token 的 SHA-256 十六进制摘要。
 *
 * @param token 明文 Token
 * @returns 小写十六进制摘要（64 字符）；Token 为空时返回 `null`
 */
export async function tokenDigest(token: string): Promise<string | null> {
  const trimmed = token.trim();
  if (!trimmed) return null;

  // 1) 原生实现（安全上下文）
  const subtle = globalThis.crypto?.subtle;
  if (subtle) {
    try {
      const bytes = new TextEncoder().encode(trimmed);
      const digest = await subtle.digest('SHA-256', bytes);
      return Array.from(new Uint8Array(digest))
        .map((b) => b.toString(16).padStart(2, '0'))
        .join('');
    } catch {
      /* 原生实现异常 → 落到纯 JS 路径 */
    }
  }

  // 2) 纯 JS 降级实现（非安全上下文也能算）
  return sha256Hex(trimmed);
}
