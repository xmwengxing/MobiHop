# MobiHop 嵌入式控制台（`ui/`）

React 19、TypeScript、Vite 和 Tailwind CSS v4。完整控制台（`/`）由 `index.html` / `src/main.tsx` 启动；快速面板（`/gui`）由 `gui.html` / `src/main-gui.tsx` 启动。保留 `/full` 和 `/mini` 兼容入口。Vite 另构建独立的云控制台 `cloud.html`；本机两个入口不会把云控制台的服务配置混进来。

## 开发与验证

在 `ui/` 使用 Node.js 22（CI 版本）或兼容版本：

```text
npm ci
npm run dev
npm run typecheck
npm run build
npm run test:browser
```

- `npm run dev` 默认监听 `5173`，将 `/api`（含 WebSocket）代理到 `http://127.0.0.1:19900`。直接访问 `/` 或 `/gui`；`npm run preview` 只预览静态产物，真实联调优先通过 Vite 开发代理或节点内嵌服务器。
- `npm run build` 生成 `ui/dist/` 并写入 `.src-hash`，**`dist/` 不入库**。`crates/mhop-rpc/build.rs` 在编译时将静态资源内嵌到节点；CI 和打包流程先构建、再检查源码与产物一致性。运行后端编译或测试期间，不要另开进程重写 `ui/dist`。
- `npm run test:browser` 需要已构建的 `dist/` 和本机 Chrome（也可用 `CHROME_PATH` 指向其他 Chromium 可执行文件）。通过临时回环服务加载实际构建产物，以隔离夹具验证浏览器交互，不写生产节点；CDP 浏览器配置放在系统临时目录。
- `npm run test:views` 检查导航、共享流程和跨窗契约；`npm run test:api-client`、`test:seeds`、`test:sha256`、`test:sha256:cross` 验证客户端；`test:remote-agent`、`test:plugin-center`、`test:plugin-sdk` 验证扩展相关契约。

## 两端入口与代码归属

| 位置 | 职责 |
| --- | --- |
| `src/App.tsx`、`src/navigation.ts` | 完整控制台分组导航（12 个一级入口 / 31 个页内入口）、`Ctrl+K` 查找、历史与草稿保护。880 px 起显示文字侧栏，更窄时用同一菜单 |
| `src/GuiApp.tsx`、`src/views/gui/GuiPages.tsx` | 快速面板六个入口和三个抽屉。概览按状态引导创建、加入、邀请、启停；查看型页面和拓扑保留，专业设置链接到完整控制台 |
| `src/components/NetworkProfiles.tsx`、`src/hooks/useNodeRuntime.tsx` | 共用组网流程与运行状态；使用后端档案，不保存前端配置副本。业务暂停时控制面保持在线 |
| `src/views/webui/NodeSettingsView.tsx`、`src/api/nodeConfig.ts` | 连接设置、到达点和配置版本；同一草稿、revision、校验、导入、脱敏导出及回滚 |
| `src/components/SurfaceLink.tsx`、`src/desktop/shell.ts` | 浏览器普通链接；桌面原生窗口 IPC，只将允许的页内片段传给完整控制台，不替换当前窗口 |
| `src/components/TopologyCanvas.tsx` | 两套 Canvas 2D 拓扑，`full` 可交互、`mini` 只读。全图和设备列表只放在概览 |
| `src/api/`、`src/hooks/`、`src/mock/` | REST 客户端与类型、健康与能力、实时事件、显式隔离的开发夹具 |

页面归属、桌面尺寸和拓扑数据口径以 `ui/src/navigation.ts` 与页面实现为准。专业写入只能在完整控制台的所属位置执行。缺少能力或数据时，展示限制，不用示例数值填空。

## 配置与鉴权

| 开发变量 | 浏览器运行时覆盖 | 用途 |
| --- | --- | --- |
| `VITE_MHOP_API_BASE` | `localStorage.mhop.apiBase` | API 基址。留空用同源路径；不要把控制面暴露到公网 |
| `VITE_MHOP_TOKEN` | `localStorage.mhop.token` | 访问令牌。常规使用页面输入或由本机桌面壳注入，不把真实 Token 写入构建环境 |
| `VITE_MHOP_MOCK=1` | `localStorage.mhop.mock=1` | 显式使用 Mock REST、WebSocket 和拓扑遥测，不请求节点。清除该开关并刷新以恢复真实联调 |

完整控制台从「设置 → 本机访问」配置 Token，快速面板从「更多 → 设备与 Token」配置。两端的 401/403 提示也可打开同一对话框。REST 用 `Authorization: Bearer`；节点事件 WebSocket 使用 SHA-256 摘要（`crypto.subtle` 优先，非安全上下文走已有的纯 JS 实现），不将明文 Token 拼入 URL。摘要也能鉴权，不应记录。真实后端无法访问或响应不符合契约时，页面显示实际错误，不自动降级到 Mock。

接口以 `crates/mhop-rpc/src/{model,config,profiles,system}.rs` 等实际契约为准，前端请求形状在 `src/api/types.ts`、`src/api/client.ts` 和各领域客户端定义。常规字段使用 `camelCase`，事件规范化保留旧的 `snake_case` 兼容。`/api/v1/transport` 只读，策略写入使用 `/api/v1/transport/policy`；节点配置保存和回滚用 `If-Match`，档案激活传 JSON 的 `expectedRevision`。
