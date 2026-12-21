# MobiHop 中继部署插件

一键部署、回滚或删除 Cloudflare 盲中继 Worker，并生成与解析 VPS 自建中继安装脚本；内置多来源优选边缘 IP 探测与策略管理。

## 功能

- Cloudflare 盲中继：部署、回滚与删除 Worker（Worker + D1 + 自定义域 + Cron + 监测面板），支持纯信令模式。
- VPS 自建中继：生成与解析自建中继安装脚本，便于按步骤部署。
- 优选边缘 IP：TCP 初筛 → TLS(SNI) + `/health` 实连 → 多流下行压测，支持候选来源与固定连接 IP 配置。
- 异步作业：耗时部署与探测通过异步作业协议执行，保持插件 RPC 响应。

## 使用

1. 在插件中心启用「中继部署」。
2. 按向导选择 Cloudflare 部署、VPS 自建脚本或优选边缘 IP 探测。
3. 部署前确认域名、Token 与相关权限；操作结果与日志可在插件页面查看。

详细说明见 [中继部署指南](../../docs/guide/zh/03-agents-and-plugins/plugin-relay-deploy.md)（[English](../../docs/guide/en/03-agents-and-plugins/plugin-relay-deploy.md)）。

## 构建与测试

`scripts/` 目录提供 Windows/Linux/macOS 的构建、打包与验收脚本；构建产物位于 `dist/`（不入库）。