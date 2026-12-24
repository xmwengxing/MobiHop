# CLI 参考

## 适用场景

你需要查询具体命令的用途、常用参数与机器可读输出，或在脚本中调用 `mobihop`。本页是常用参考；每个子命令的完整参数请以 `mobihop <command> --help` 为准。

## 全局约定

- 插件数据目录参数 `--data-dir` 位于 `plugin` 子命令下（`mobihop plugin --data-dir <dir> ...`）；核心节点命令的 `--data-dir` 可用于 `keygen`、`status`、`service` 等。
- 许多只读命令支持 `--json`，输出结构化 JSON，便于脚本消费；交互确认类命令常提供 `--yes` 跳过确认（仅在你已清楚后果时使用）。
- 启动节点（`up`）通常需要管理员 / root 以创建 `mobihop0` TUN 接口。
- 含密码 / PSK / Token 的命令输出默认做脱敏；不要把完整邀请链接或令牌贴到日志。

## 核心命令表

| 命令 | 用途 |
|---|---|
| `mobihop plan` / `apply` | 预览或应用网络配置计划 |
| `mobihop keygen` | 生成或查看节点身份（NodeId / 身份公钥 / 隧道公钥） |
| `mobihop up --config <file>` | 前台启动节点（Ctrl-C 停止） |
| `mobihop down` | 请求运行中的节点停机（同一 data_dir） |
| `mobihop status` | 节点总览：已知节点、链路、会话、路由、直连/中继、流量 |
| `mobihop peers` | 对端列表：虚拟 IP、下一跳、RTT、丢包、直连与工具徽章 |
| `mobihop routes` | 转发表：虚拟 IP 与子网路由 |
| `mobihop paths` | 路径切换历史与原因 |
| `mobihop diag` | 本机诊断摘要 |
| `mobihop audit-export` | 导出审计记录 |
| `mobihop invite` / `join` | 生成或消费一键入网邀请链接 |
| `mobihop relay-deploy ...` | 中继部署：Cloudflare / 自建 / 解析 / 应用 / 实例 / 回滚 |
| `mobihop multi --manifest <file>` | 多网络实例 supervisor；加 `--status` 只读聚合状态 |
| `mobihop service install\|uninstall\|status\|start\|stop\|restart` | 系统服务管理 |
| `mobihop update verify\|apply\|rollback` | 校验签名升级清单、应用升级与回滚 |
| `mobihop fetch-wintun` | 获取 Windows 所需的 Wintun 驱动程序 |
| `mobihop config-ensure` | 校验 / 补全配置基础项 |
| `mobihop mcp-bridge` | 智能体 MCP 桥接入口 |

> 子命令的实际名称与参数可能随版本增加，运行 `mobihop --help` 查看当前列表。
>
> HTTP 传输模式（`mcp-bridge http`）仅允许绑定回环 IP，并强制要求 `Authorization: Bearer` 请求头。首次启动会自动生成令牌文件 `<数据目录>/mcp-http.token`（Unix 权限 `0600`），MCP 客户端需从该文件读取令牌；若文件内容损坏会直接报错而不是静默覆盖。

## 常用示例

```bash
# 身份与入网
mobihop keygen --data-dir ~/.mobihop
mobihop invite --config node.toml --blind-relay 203.0.113.10:52018=<NODE_ID> --ttl-seconds 3600
mobihop join 'mobihop://join/v1/<...>' --data-dir ~/.mobihop
mobihop up --config ~/.mobihop/mobihop.toml

# 状态与诊断（JSON）
mobihop status --json
mobihop peers --json
mobihop routes --json
mobihop paths --json
mobihop diag --json

# 多实例
mobihop multi --manifest ./multi-instance.toml --status --json

# 中继部署（重型子命令需本地节点与插件运行）
MH_CLOUDFLARE_TOKEN='<token>' MH_CLOUDFLARE_ACCOUNT_ID='<account-id>' \
  mobihop relay-deploy cloudflare --domain relay.example.com --yes --json
mobihop relay-deploy self-hosted --public-addr 203.0.113.10:52018
mobihop relay-deploy instances
mobihop relay-deploy rollback --worker-name mobihop-edge-relay --yes
# parse 完全离线（无需节点、Token 文件或插件）；apply 直接走 Core 唯一写路径
mobihop relay-deploy parse --output "$(cat relay-init.txt)" --json
mobihop relay-deploy apply --kind selfHosted --addr 203.0.113.10:52018 --blind --yes
```

`relay-deploy` 子命令的运行模型与安全边界：

- **单一 Companion 进程**：`cloudflare`、`self-hosted`、`instances`、`rollback` 都通过本地控制 API 的 Bearer 作业代理（`POST /api/v1/relay-deploy/jobs` 并轮询 `GET .../jobs/{id}`）调用节点托管的那个 Companion，CLI **绝不自行启动 Companion**。节点未启动时会明确提示「请先启动节点」，插件未安装、未启用或缺少 `native.rpc` / `native.data_dir` 权限时会明确报错。
- **`--yes` 语义**：`cloudflare`、`rollback`、`apply` 必须显式加 `--yes`（不带 `--yes` 会直接拒绝执行）。CLI 在本地控制 API 路径的 `--yes` 由服务端内部 Bearer 审批票据确认并在服务端盖章 `confirm: true`；而插件 iframe 界面的非只读操作必须经宿主原生确认框与单次 `approvalId` 票据（iframe 自填 `confirm` 无效）。`--yes` 不会把 Cloudflare Token 打印到 stdout（`--json` 时 stdout 保持纯 JSON，进度写 stderr）。
- **`parse` 完全离线**：直接从 stdin 或 `--output` 解析 `MOBIHOP_RELAY_*`、JSON 或 TOML 片段，不读控制 Token、不连节点、不需要插件运行；非盲结果中的准入令牌单独放在 `relay_token` 字段，不写入 `[[relays]]` 片段。
- **`apply` 与令牌只写**：`apply` 调 Core `POST /api/v1/relay/deploy/apply`（需 `--yes`），参数为 `--kind`（`cloudflareEdgeRoom` 或 `selfHosted`）、`--addr`、可选 `--node-id` 与 `--blind`。非盲准入令牌的只写回填字段 `relayToken` 由 Core `apply` API 与插件界面提供（CLI `apply` 无 `--relay-token` 旗标）；配置中 `relay_token` 不回显明文，改动需重启。
- **限流与队列**：Companion 队列最多 4 并发 + 16 排队，满载返回 `busy`（本地 API HTTP 429、`code: "busy"`），CLI 以非零码退出，请稍后重试；支持安全点合作式取消与补偿报告。这些部署工具同时声明了 `expose_to_agent = false`，不会暴露给 `mcp-bridge` 智能体工具调用。详细指南见 [中继部署插件](../03-agents-and-plugins/plugin-relay-deploy.md)。

## 插件子命令

```bash
mobihop plugin --help
mobihop plugin new hello --id com.example.hello
mobihop plugin test .
mobihop plugin keygen --out ..
mobihop plugin trust add ../plugin.pub --name local-dev
mobihop plugin pack . --key ../plugin.key
mobihop plugin inspect dist/com.example.hello-0.1.0 --json
mobihop plugin install dist/com.example.hello-0.1.0
mobihop plugin install npm:@mobihop/plugin-file-transfer@0.6.2 --json
mobihop plugin enable com.example.hello --grant-all
mobihop plugin search file-transfer --json
mobihop plugin market-validate packaging/plugin-marketplace/data --offline --json
mobihop plugin list --json
mobihop plugin rollback <id>
mobihop plugin remove <id>
```

详细语义见 [插件开发](../03-agents-and-plugins/plugin-authoring.md) 与 [Manifest Schema](../../../mhop-plugin.schema.json)。

## 预期结果与验证

- `mobihop --version` 与安装包 / 发布版本一致。
- `mobihop <command> --help` 成功输出且参数与你的脚本匹配。
- 使用 `--json` 的命令输出可被 JSON 解析器正常解析。

## 常见问题与安全提示

- **`plugin --data-dir` 位置写错**：放在 `plugin` 后面、子命令之前；不要与顶层参数混用。
- **升级脚本未经签名校验**：始终使用 `mobihop update verify/apply`，不要手工替换运行中的二进制后宣称升级成功。
- **避免在命令行直接传 Token**：优先环境变量或受限文件；Shell 历史可能记录参数。

---

**上一篇：** [设置与国际化](settings-and-i18n.md) · **返回：** [文档首页](../README.md) · **下一篇：** [配置参考](config-reference.md)