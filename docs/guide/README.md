# MobiHop 官方文档 / Official Documentation

选择你熟悉的语言阅读完整图文指南。两种语言内容一一对应，截图与示例命令保持同步。

**中文（简体）** → [MobiHop 官方文档（中文）](zh/README.md)

**English** → [MobiHop Official Guide (English)](en/README.md)

## 从这里开始

| 我想…… | 中文入口 | English entry |
|---|---|---|
| 第一次安装并连上两台设备 | [快速开始 · 桌面快速面板](zh/01-getting-started/quickstart-gui.md) | [Quick start · Quick Panel](en/01-getting-started/quickstart-gui.md) |
| 用命令行 / 脚本入网 | [快速开始 · 命令行](zh/01-getting-started/quickstart-cli.md) | [Quick start · CLI](en/01-getting-started/quickstart-cli.md) |
| 了解产品与安全模型 | [产品介绍](zh/01-getting-started/introduction.md) | [Introduction](en/01-getting-started/introduction.md) |
| 查命令或配置字段 | [CLI 参考](zh/05-security-and-reference/cli-reference.md) / [配置参考](zh/05-security-and-reference/config-reference.md) | [CLI reference](en/05-security-and-reference/cli-reference.md) / [Configuration reference](en/05-security-and-reference/config-reference.md) |
| 自建中继或控制面 | [自托管盲中继](zh/04-self-hosting-and-ops/self-hosted-relay.md) / [自托管控制面](zh/04-self-hosting-and-ops/self-hosted-control.md) | [Self-hosted relay](en/04-self-hosting-and-ops/self-hosted-relay.md) / [Self-hosted control plane](en/04-self-hosting-and-ops/self-hosted-control.md) |
| 开发或发布插件 | [插件开发](zh/03-agents-and-plugins/plugin-authoring.md) | [Plugin authoring](en/03-agents-and-plugins/plugin-authoring.md) |
| 部署、升级与排障 | [服务与升级](zh/04-self-hosting-and-ops/services-and-upgrade.md) / [常见故障排查](zh/05-security-and-reference/troubleshooting.md) | [Services & upgrade](en/04-self-hosting-and-ops/services-and-upgrade.md) / [Troubleshooting](en/05-security-and-reference/troubleshooting.md) |

## 按角色阅读

- **普通用户**：介绍 → 安装 → 图形界面快速开始 → 概览拓扑、网络管理、路由与出口 → 设置与语言。
- **高级用户 / 运维**：命令行快速开始 → 自托管中继与控制面 → 服务与升级 → Docker 与 NAS → 性能调优 → 安全与 ACL → 日志与排障。
- **插件与智能体开发者**：智能体协同、远程智能体 → 插件市场 → 逐篇官方插件说明 → 插件开发 → 插件安全与签名文档。

## 深入阅读（仓库内既有技术文档）

- [文档总索引](../README.md)（包含架构、决策记录 ADR、发布流水线、插件开发/签名/分发细节）
- [路线图](../ROADMAP.md)

> 文档站内的截图均在 **Mock 演示模式**下由 `ui/scripts/capture-docs-screenshots.mjs` 自动生成（不连接真实后端，不含真实节点地址或凭据），每张图对应 `docs/assets/screenshots/manifest.json` 中记录的语言、主题、视口与路由。

---

**返回：** [仓库文档总索引](../README.md)