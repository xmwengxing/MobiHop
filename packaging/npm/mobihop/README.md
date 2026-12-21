# @mobihop/cli

Cross-platform CLI for **MobiHop** — a self-hostable mesh networking system with P2P-first NAT traversal, Noise IKpsk2 + optional ML-KEM-768 hybrid encryption, multi-hop relay fallback, plugins, and AI agent MCP bridging.

> 中文说明见 [README.zh-CN.md](./README.zh-CN.md)。

## Install

```bash
npm install -g @mobihop/cli
mobihop --version
```

This package installs a precompiled native binary through `optionalDependencies` for your OS and CPU architecture. **No `postinstall` scripts are executed.**

Supported platforms:
- Windows x64 (`@mobihop/cli-win32-x64`, includes official signed `wintun.dll` and license notices)
- Linux x64 (`@mobihop/cli-linux-x64`, glibc ≥ 2.28)
- Linux arm64 (`@mobihop/cli-linux-arm64`, glibc ≥ 2.28)
- Linux armv7 (`@mobihop/cli-linux-armv7`, glibc ≥ 2.28)
- macOS Intel (`@mobihop/cli-darwin-x64`)
- macOS Apple Silicon (`@mobihop/cli-darwin-arm64`)

## Quick Start

```bash
mobihop keygen --data-dir ~/.mobihop
sudo mobihop up --config ~/.mobihop/node.toml   # Administrator / root required for TUN
mobihop status --json
mobihop peers --json
mobihop plugin list --json
```

## Notes

- Running `mobihop up` requires Administrator (Windows) or root / `CAP_NET_ADMIN` (Linux/macOS) to create the TUN interface and configure routes.
- Do **not** pass `--omit=optional` or `--no-optional`, or the platform binary package will be skipped.
- Source & full documentation: https://github.com/xmwengxing/MobiHop

## License

GNU Affero General Public License v3.0 only (AGPL-3.0-only). The Windows platform package bundles the unmodified official signed `wintun.dll` alongside its original license and notice files.
