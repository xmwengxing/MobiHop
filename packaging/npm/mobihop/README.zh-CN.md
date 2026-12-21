# @mobihop/cli

**MobiHop** 跨平台异地组网命令行工具：P2P 直连优先、Noise IKpsk2 + 可选 ML-KEM-768 后量子混合握手、多跳 Mesh、中继兜底、插件管理与 AI 智能体 MCP 桥接。

> English docs: [README.md](./README.md)。

## 安装

```bash
npm install -g @mobihop/cli
mobihop --version
```

本包通过 `optionalDependencies` 直接分发对应平台与架构的预编译原生二进制，**不包含任何 `postinstall` 脚本**。

支持平台：
- Windows x64（`@mobihop/cli-win32-x64`，随包附官方签名 `wintun.dll` 与许可证声明）
- Linux x64（`@mobihop/cli-linux-x64`，glibc ≥ 2.28）
- Linux arm64（`@mobihop/cli-linux-arm64`，glibc ≥ 2.28）
- Linux armv7（`@mobihop/cli-linux-armv7`，glibc ≥ 2.28）
- macOS Intel（`@mobihop/cli-darwin-x64`）
- macOS Apple Silicon（`@mobihop/cli-darwin-arm64`）

## 快速开始

```bash
mobihop keygen --data-dir ~/.mobihop
sudo mobihop up --config ~/.mobihop/node.toml   # 创建 TUN 需要管理员 / root 权限
mobihop status --json
mobihop peers --json
mobihop plugin list --json
```

## 注意事项

- 请勿使用 `--omit=optional` 或 `--no-optional`，否则不会安装当前平台的原生二进制子包。
- 源码与完整文档：https://github.com/xmwengxing/MobiHop

## 许可证

GNU Affero General Public License v3.0（AGPL-3.0-only）。Windows 平台子包随附未经修改的官方签名 `wintun.dll` 及其原始许可证/声明文件。
