/**
 * MobiHop 控制台运行时配置解析。
 *
 * 优先级（从高到低）：
 * 1. `localStorage` 运行时覆盖（便于开发期随时切换 Mock / Token / 基址，无需重新打包）
 * 2. Vite 环境变量（构建期注入）
 * 3. 内置默认值
 *
 * 环境变量：
 * - `VITE_MHOP_API_BASE` —— API 基址，例如 `http://127.0.0.1:19900`
 * - `VITE_MHOP_TOKEN`   —— Bearer Token
 * - `VITE_MHOP_MOCK`    —— 设为 `1` 时使用本地 Mock 数据，完全不请求后端
 */

/** 本机 `mhopd` 控制面的默认监听地址。 */
export const DEFAULT_API_BASE = 'http://127.0.0.1:19900';

/** `localStorage` 键名常量。 */
export const STORAGE_KEYS = {
  token: 'mhop.token',
  apiBase: 'mhop.apiBase',
  mock: 'mhop.mock',
} as const;

function readStorage(key: string): string {
  try {
    if (typeof localStorage === 'undefined') return '';
    return (localStorage.getItem(key) ?? '').trim();
  } catch {
    // 隐私模式 / 禁用存储时静默降级
    return '';
  }
}

function writeStorage(key: string, value: string): void {
  try {
    if (typeof localStorage === 'undefined') return;
    if (value) localStorage.setItem(key, value);
    else localStorage.removeItem(key);
  } catch {
    /* 忽略存储失败 */
  }
}

/** 是否启用 Mock 模式（不请求后端）。 */
export function isMockEnabled(): boolean {
  const runtime = readStorage(STORAGE_KEYS.mock);
  if (runtime) return runtime === '1' || runtime.toLowerCase() === 'true';
  const env = (import.meta.env?.VITE_MHOP_MOCK ?? '').toString().trim();
  return env === '1' || env.toLowerCase() === 'true';
}

/** 读取当前 Bearer Token（运行时覆盖优先于环境变量）。 */
export function getToken(): string {
  return readStorage(STORAGE_KEYS.token) || (import.meta.env?.VITE_MHOP_TOKEN ?? '').toString().trim();
}

/** 覆盖 Bearer Token（写入 `localStorage`）。 */
export function setToken(token: string): void {
  writeStorage(STORAGE_KEYS.token, token.trim());
}

/**
 * 解析 API 基址。
 *
 * - 显式配置（`localStorage.mhop.apiBase` / `VITE_MHOP_API_BASE`）时按其拼接绝对 URL。
 * - 未配置时返回空串表示 **同源相对路径**：
 *   - 开发期由 Vite `server.proxy` 把 `/api` 转发到 `http://127.0.0.1:19900`；
 *   - 生产期页面与 API 同属 `mhopd` 内嵌静态服务，相对路径可在任意挂载点生效。
 */
export function getApiBase(): string {
  const explicit =
    readStorage(STORAGE_KEYS.apiBase) || (import.meta.env?.VITE_MHOP_API_BASE ?? '').toString().trim();
  return explicit.replace(/\/+$/, '');
}

/** 拼接完整 REST URL。 */
export function apiUrl(path: string): string {
  const base = getApiBase();
  const suffix = path.startsWith('/') ? path : `/${path}`;
  return `${base}${suffix}`;
}

/**
 * 拼接指定控制 API 的 WebSocket 路径（默认事件流，不含查询参数）。
 *
 * - 页面通过 http(s) 提供时使用同源地址（适配 Vite `ws:true` 代理与内嵌服务）；
 * - 页面以 `file://` 打开时回退到 `DEFAULT_API_BASE` 的 ws 协议地址。
 */
export function wsBaseUrl(path = '/api/v1/ws'): string {
  const base = getApiBase();
  if (base) {
    return `${base.replace(/^http:/, 'ws:').replace(/^https:/, 'wss:')}${path}`;
  }
  if (typeof location !== 'undefined' && /^https?:$/.test(location.protocol)) {
    return `${location.protocol === 'https:' ? 'wss:' : 'ws:'}//${location.host}${path}`;
  }
  return `${DEFAULT_API_BASE.replace(/^http:/, 'ws:')}${path}`;
}

/**
 * 拼接 WebSocket 完整 URL。
 *
 * ⚠️ 安全约定：浏览器 WS 不能自定义请求头，鉴权只能走查询参数。
 * Rust 侧**只接受 Token 的 SHA-256 摘要**（`mhop_rpc::auth::token_digest`），
 * **明文 Token 绝不进 URL**。因此本函数接收的是**已算好的摘要**，不是明文。
 *
 * @param digest Token 的 SHA-256 十六进制摘要；为空表示不带鉴权参数。
 */
export function wsUrl(digest: string): string {
  const base = wsBaseUrl();
  return digest ? `${base}?token=${encodeURIComponent(digest)}` : base;
}
