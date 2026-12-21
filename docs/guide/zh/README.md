# MobiHop 官方文档（简体中文）

把分散在不同网络的电脑、NAS 与服务器连成一个**端到端加密的虚拟局域网**。不用改默认网关，不接管系统全局流量；直连优先，打不通时自动经盲中继兜底。

> 阅读英文版：[English Guide](../en/README.md)

## 按目标开始

1. **第一次使用**：[产品介绍](01-getting-started/introduction.md) → [安装](01-getting-started/installation.md) → [图形界面快速开始](01-getting-started/quickstart-gui.md)
2. **脚本或无桌面设备**：[命令行快速开始](01-getting-started/quickstart-cli.md)
3. **已经组网，想进一步管控**：[概览与拓扑](02-core-features/overview-topology.md) → [网络管理](02-core-features/network-management.md) → [路由与出口](02-core-features/routing-and-exit.md)
4. **自建中继 / 控制面 / 部署运维**：[自托管盲中继](04-self-hosting-and-ops/self-hosted-relay.md) → [服务与升级](04-self-hosting-and-ops/services-and-upgrade.md) → [Docker 与 NAS](04-self-hosting-and-ops/docker-and-nas.md)
5. **插件与智能体**：[智能体协同](03-agents-and-plugins/agent-hub.md) → [插件市场](03-agents-and-plugins/plugin-marketplace.md) → [插件开发](03-agents-and-plugins/plugin-authoring.md)
6. **遇到问题**：[常见故障排查](05-security-and-reference/troubleshooting.md) · [常见问题 FAQ](05-security-and-reference/faq.md) · [兼容性说明](05-security-and-reference/compatibility.md)

## 按角色导航

| 角色 | 推荐阅读顺序 |
|---|---|
| **普通用户** | 产品介绍 → 安装 → 图形界面快速开始 → 概览拓扑 → 网络管理 → 优化与体检 → 路由与出口 → 设置与语言 → 常见问题 |
| **高级用户 / 运维** | 命令行快速开始 → CLI 参考 → 配置参考 → 自托管盲中继 → 自托管控制面 → 服务与升级 → Docker 与 NAS → 性能调优 → 安全与 ACL → 日志与诊断 |
| **插件 / 智能体开发者** | 智能体协同 → 远程智能体 → 插件市场 → 官方插件（文件传输 / 中继部署 / 远程桌面）→ 插件开发 → [插件开发指南](03-agents-and-plugins/plugin-authoring.md) |

## 文档结构

- **01 · 入门**：介绍、安装、图形界面快速开始、命令行快速开始
- **02 · 核心功能**：概览与拓扑、网络管理、路由与出口、网络体检与优化、远程开机
- **03 · 智能体与插件**：智能体协同、远程智能体、插件市场、文件传输、中继部署、远程桌面、插件开发
- **04 · 自托管与运维**：盲中继、控制面、服务与升级、Docker 与 NAS、性能调优
- **05 · 安全与参考**：安全与 ACL、日志与诊断、设置与国际化、CLI 参考、配置参考、兼容性、故障排查、FAQ

> 仓库根目录执行 `node scripts/check-docs.mjs` 会校验中英文镜像、内部链接/图片与截图 manifest；文档截图由 `node ui/scripts/capture-docs-screenshots.mjs --verify` 校验。

---

**返回：** [文档总入口](../README.md)