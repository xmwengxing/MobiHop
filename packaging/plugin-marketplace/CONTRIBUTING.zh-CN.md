# 参与 MobiHop 插件市场

English: [CONTRIBUTING.md](CONTRIBUTING.md)

本仓库/模板只保存**插件市场元数据**。所有投稿都是**仅修改 YAML 的 Pull Request**：
在 `data/plugins/<slug>.yml` 新增或更新一个文件。维护者审阅 YAML，CI 负责校验并重新生成 `index.json` 与 README。

## 基本规则

1. **禁止手改生成物。** `index.json`、`README.md`、`README.zh-CN.md` 由 `npm run build` 生成；`npm run check` 会在不一致时失败。
2. **每个插件一个文件。** 文件名必须等于 `<slug>.yml`（小写 kebab-case）。
3. **只写精确版本。** `version` 必须与已发布包的 Manifest 版本一致；CI 拒绝 `^1.0.0` 这类版本范围。
4. **仅接受签名包。** MobiHop 在安装时会拒绝未签名的远程/npm 插件（严格签名策略，不提供 `allowUnsigned` 旁路）。官方条目必须声明 `signatureKeyId`，并且只在 `@mobihop/` npm 作用域发布。
5. **PR 中不得包含可执行代码。** 投稿 PR 只允许改动 `data/plugins/` 下的 YAML 元数据，不要新增脚本、二进制或工作流改动。
6. **审核政策：** 禁止恶意软件、窃取凭据、规避检测、垃圾信息、冒充他人；维护者可随时下架条目。

## 条目格式

字段定义见 [`schema/plugin-entry.schema.json`](schema/plugin-entry.schema.json)，示例模板见 [`examples/`](examples/)。

必填字段：`id`、`slug`、`name.en`、`name.zh-CN`、`description.en`、`description.zh-CN`、`version`、`category`、`runtime`、`platforms`、`tags`、`license`、`publisher`、`official`，以及且仅有一种 `source`：

- `source.npm.package`：裸 npm 包名（不允许带版本）。须先发布到 npm。以 `*-<os>-<arch>` 结尾的 `optionalDependencies`（例如 `*-win32-x64`、`*-linux-x64`）会作为平台子包在相同的 SRI 与签名校验后一并安装。
- `source.bundle.url` + `source.bundle.sha256`：静态插件 bundle JSON（Phase E-2 格式）及 bundle 字节的 SHA-256。

## 本地校验

```bash
npm run validate          # 离线结构校验
npm run validate:remote   # 额外校验 npm/bundle 来源、Manifest 身份与 key id
npm run build             # 重新生成 index.json 与 README
npm run check             # 校验生成物是否最新
npm run health:remote     # 定时健康探测（联网）
```

安装 `@mobihop/cli` 后，还应执行权威的 Manifest/签名校验：

```bash
mobihop plugin market-validate data/plugins
```

## PR 流程

1. 提交只修改 `data/plugins/<slug>.yml`（如已运行 `npm run build`，包含生成物）的 PR。
2. CI 运行离线校验、生成物漂移检查，并在可用时运行 `mobihop plugin market-validate`。
3. 维护者审阅源码仓库、发布者身份、权限申请与签名公钥。
4. 合并后发布工作流将 `index.json` 部署到 GitHub Pages。

## 下架 / 撤销

若已发布插件被入侵或违反政策，维护者删除对应 YAML 并重新部署索引。终端用户还应对受影响的构建运行 `mobihop plugin trust revoke-package <hash>`；从索引移除只影响发现入口，不是密码学信任锚。