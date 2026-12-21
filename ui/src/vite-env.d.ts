/// <reference types="vite/client" />

/**
 * Vite 环境变量类型声明。
 *
 * MobiHop 控制台使用的构建期变量：
 * - `VITE_MHOP_API_BASE` —— 控制面基址
 * - `VITE_MHOP_TOKEN`    —— Bearer Token
 * - `VITE_MHOP_MOCK`     —— 设为 `1` 启用本地 Mock 数据
 */
interface ImportMetaEnv {
  readonly VITE_MHOP_API_BASE?: string;
  readonly VITE_MHOP_TOKEN?: string;
  readonly VITE_MHOP_MOCK?: string;
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}
