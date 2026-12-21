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

# 中继部署
mobihop relay-deploy self-hosted --public-addr 203.0.113.10:52018
mobihop relay-deploy apply --kind selfHosted --addr 203.0.113.10:52018 --blind --yes
```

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