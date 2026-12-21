# MobiHop 远程桌面插件

在加密的 MobiHop 网络上查看并控制远程桌面，支持原生查看器窗口与浏览器查看器。

## 功能

- 多会话并行查看，运行时多屏与画质切换。
- 键盘/鼠标控制、剪贴板与文件互传、系统音频、桌面墙缩略巡检与系统级虚拟手柄注入（由平台支持情况决定）。
- 一次性协助码、按设备访问密码、隐私屏与操作审计。
- 被控端与主控端解耦，支持独立原生窗口或浏览器标签页查看。

## 平台支持

- Windows：支持被控与主控。
- Linux：支持 X11；Wayland-only 环境暂不支持。
- macOS：支持被控与主控（需授予屏幕录制与辅助功能权限）。

详细说明见 [远程桌面指南](../../docs/guide/zh/03-agents-and-plugins/plugin-remote-desktop.md)（[English](../../docs/guide/en/03-agents-and-plugins/plugin-remote-desktop.md)）。

## 构建与测试

`scripts/` 目录提供 Windows/Linux/macOS 的 companion 构建与打包脚本；构建产物位于 `dist/`（不入库）。运行时所需系统权限与限制由平台决定。