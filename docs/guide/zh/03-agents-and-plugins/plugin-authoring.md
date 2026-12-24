# 插件开发

## 适用场景

你想为 MobiHop 编写一个插件：从模板生成工程、在无节点环境运行测试、生成签名密钥并打包、在本地安装调试，最终发布到 npm 或静态市场索引。

## 前置条件

- Rust 工具链与仓库内的插件 SDK / CLI 模板；TypeScript 模板为实验性支持。
- 可参考 [Manifest Schema](../../../mhop-plugin.schema.json) 与 `docs/` 下的示例配置。
- 私钥只保存在本机安全位置，不提交仓库；签名密钥与信任库是两件事：`pack --key` 只写签名块，不会自动信任公钥。

## 10 分钟上手

```bash
# 1. 生成工程（默认 Rust + wit-bindgen）
mobihop plugin new hello --id com.example.hello

# 2. 无节点测试：Mock Host 断言插件调用了 Host API
cd hello
mobihop plugin test .

# 3. 生成密钥并信任公钥（一次即可；私钥不要提交）
mobihop plugin keygen --out ..
mobihop plugin trust add ../plugin.pub --name local-dev

# 4. 构建、打包、签名（产物在 dist/com.example.hello-0.1.0/）
mobihop plugin pack . --key ../plugin.key

# 5. 安装并启用
mobihop plugin install dist/com.example.hello-0.1.0
mobihop plugin enable com.example.hello --grant-all
```

开发期热重载使用 `mobihop plugin dev .`（构建 → 打包 → 卸载旧版本 → 安装 → 启用；监听源码变更，节点在数秒内自动重载）。

## 清单、权限与配置

- 插件清单遵循 `docs/mhop-plugin.schema.json` 与示例 `docs/mhop-plugin.*.example.toml`，定义 ID、版本、运行时、权限、平台与入口。
- 权限必须最小化：只声明真正需要的 Host API 与数据目录；宿主不会仅因为插件声明了权限就自动授予，用户仍需在权限弹窗中审阅。
- `[config]` 可在 WebUI 渲染配置控件；GUI 快速面板仅渲染枚举类型。敏感值不要写入日志。
- 插件界面运行在沙箱 iframe 中，消息桥先校验 `event.source` 与 opaque origin，再转发宿主调用；界面不得绕过 Host API 直接访问网络或文件。非只读后台作业若需用户确认，应由宿主确认后换取服务端单次 `approvalId` 票据执行，iframe 自填 `confirm: true` 不代表已获得宿主授权。
- **`expose_to_agent`（仅 `native-companion`）**：缺省 `true` 以保持兼容；设为 `false` 时，`mcp-bridge` 等智能体工具桥**不会**为该插件拉起 Companion 进程，也**不会**把它的工具注册给 LLM / MCP 客户端（适合 UI 编排或含云端高危写操作的插件，例如官方 `relay-deploy`）。该开关不影响宿主插件界面通过受控的 `native.call` 通道调用 Companion，但插件界面会受各自工具的服务端权限与审批票据约束。打包时必须把 `ui/index.html` 引用的所有静态资源（如 `logic.js`、`style.css`）一并放入包内 `ui/` 目录。

## 签名、发布与 npm

- 发布前用发布私钥签名；用户侧必须先通过 CLI 信任公钥，信任写入口不在 UI。
- 静态索引 `index.json` 支持 v1（bundle）与 v2（bundle 或 npm + 展示元数据、双语描述 `descriptionI18n`）。从 npm 安装时宿主解析平台子包、SRI 完整性与 Ed25519 签名，且不运行任何生命周期脚本。
- 官方发布的命令示例：

```bash
mobihop plugin market-validate packaging/plugin-marketplace/data --offline --json
mobihop plugin hash dist/com.example.hello-0.1.0
```

发布命令（`npm publish`、推送 tag 等）需要单独授权；未发布前不要把本地构建描述成已上线。

## 运行时的信任边界

- **Declarative**：只声明 UI 与配置，不执行代码。
- **Wasm Component**：在沙箱内运行，经 Host API 访问能力。
- **Native Companion**：以本机进程运行，受宿主启动、权限与数据目录治理；签名与信任状态在安装时严格校验，远程包没有未签名旁路。

## 预期结果与验证

- 无节点测试通过；`mobihop plugin inspect <包> --json` 能看到清单、权限、平台与签名状态。
- 本地安装后出现在 WebUI「已安装」，权限弹窗列出预期权限，启用前不会自动运行。
- `market-validate --offline --json` 返回 `ok: true`。

## 常见问题与安全提示

- **安装报 UntrustedKey**：先 `trust add` 对应公钥，再安装；不要为了省事使用未签名远程包。
- **界面打不开**：检查插件是否已启用、是否刚升级后回到未启用状态，以及 iframe capability 是否有效。
- **测试覆盖**：优先使用模板自带的无节点测试与 Mock Host，不要依赖真实网络或真实用户目录。

---

**上一篇：** [远程桌面插件](plugin-remote-desktop.md) · **返回：** [文档首页](../README.md) · **下一篇：** [自托管盲中继](../04-self-hosting-and-ops/self-hosted-relay.md)