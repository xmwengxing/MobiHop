# MobiHop 内置插件

本目录包含三个官方内置插件，随完整安装包分发，可在插件中心按需启用：

| 插件 | 插件 ID | 运行时 | 说明 |
|---|---|---|---|
| [文件传输](file-transfer/README.md) | `com.mobihop.file-transfer` | `native-companion` | 双栏文件传输、断点续传与文件夹同步 |
| [远程桌面](remote-desktop/README.md) | `com.mobihop.remote-desktop` | `native-companion` | 在加密的 MobiHop 网络上查看与控制远程桌面 |
| [中继部署](relay-deploy/README.md) | `com.mobihop.relay-deploy` | `native-companion` | 部署 Cloudflare 盲中继 Worker、生成 VPS 脚本与优选边缘 IP |

各插件目录的 `scripts/` 保存对应的构建、打包与测试脚本；产物随 Windows 安装包、Linux 完整 deb 与 macOS DMG 携带。插件默认展示但不自动启用，用户确认权限后启用。

插件契约与开发方式见 [插件开发指南](../docs/guide/zh/03-agents-and-plugins/plugin-authoring.md)（[English](../docs/guide/en/03-agents-and-plugins/plugin-authoring.md)）与 [Manifest Schema](../docs/mhop-plugin.schema.json)。