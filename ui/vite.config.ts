import { fileURLToPath, URL } from 'node:url';
import { defineConfig, type Plugin } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';

/**
 * `/gui` 在开发 / 预览服务器中的入口重写。
 *
 * 生产环境由 `mhop-rpc` 的静态资源路由直接把 `/gui` 映射到 `gui.html`；
 * Vite 开发与 preview 服务器需要同样的语义，否则 `/gui` 会落到 SPA fallback
 * 或 404。`/gui/` 也收敛到同一入口，避免相对资源被解析到 `/gui/assets`。
 */
function guiEntryPlugin(): Plugin {
  const rewrite = (url: string | undefined): string | undefined => {
    if (!url) return url;
    const [path, search = ''] = url.split('?');
    if (path === '/gui' || path === '/gui/') {
      return `/gui.html${search ? `?${search}` : ''}`;
    }
    // 原型设计的语义入口（生产环境由 mhop-rpc 302 到 /gui 与 /）：
    // 开发服务器直接映射到对应 HTML，保持两边行为一致。
    if (path === '/mini' || path === '/mini/') {
      return `/gui.html${search ? `?${search}` : ''}`;
    }
    if (path === '/full' || path === '/full/') {
      return `/index.html${search ? `?${search}` : ''}`;
    }
    return url;
  };

  return {
    name: 'mhop-gui-entry',
    configureServer(server) {
      server.middlewares.use((req, _res, next) => {
        req.url = rewrite(req.url);
        next();
      });
    },
    configurePreviewServer(server) {
      server.middlewares.use((req, _res, next) => {
        req.url = rewrite(req.url);
        next();
      });
    },
  };
}

/**
 * MobiHop 控制台构建配置。
 *
 * - 多页入口：`index.html`（完整 WebUI）与 `gui.html`（精简快速面板）；
 * - `base: './'`：产物使用相对路径，便于被 `rust-embed` 内嵌进 `mhopd` 后
 *   在 `/`、`/gui` 等入口下正常加载静态资源；
 * - 两套页面树共用 `src/components`、`src/api` 与能力契约，但入口与导航独立；
 * - 开发期把 `/api`（含 WebSocket 升级）代理到本地 `mhopd` 控制面。
 */
export default defineConfig({
  base: './',
  appType: 'mpa',
  plugins: [guiEntryPlugin(), react(), tailwindcss()],
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    assetsDir: 'assets',
    sourcemap: false,
    chunkSizeWarningLimit: 1200,
    rollupOptions: {
      input: {
        main: fileURLToPath(new URL('./index.html', import.meta.url)),
        gui: fileURLToPath(new URL('./gui.html', import.meta.url)),
        cloud: fileURLToPath(new URL('./cloud.html', import.meta.url)),
        pluginWindow: fileURLToPath(new URL('./plugin-window.html', import.meta.url)),
      },
    },
  },
  server: {
    port: 5173,
    strictPort: false,
    proxy: {
      '/api': {
        target: 'http://127.0.0.1:19900',
        changeOrigin: false,
        ws: true,
      },
    },
  },
  preview: {
    port: 4173,
    strictPort: false,
  },
});
