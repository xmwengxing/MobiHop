<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="ui/src/assets/brand/lockup-horizontal.svg">
    <source media="(prefers-color-scheme: light)" srcset="ui/src/assets/brand/lockup-horizontal-on-light.svg">
    <img src="ui/src/assets/brand/lockup-horizontal.svg" alt="MobiHop" width="360">
  </picture>
</h1>

<p align="center"><strong>无界互联 · Boundless connectivity</strong></p>
<p align="center"><a href="README.md">English</a> | <strong>简体中文</strong></p>

**跨网络的一张端到端加密虚拟局域网。** MobiHop 把位于不同 NAT、不同运营商背后的电脑、NAS 与服务器连成同一个端到端加密的 Mesh 网络：优先 P2P 直连，直连失败自动经盲中继兜底，并支持多跳转发、异地局域网互通与显式 Exit Node。协议、数据面和控制面均为自研实现，可完全自托管。

**面向个人多设备开发者与小型研发团队的「私有跨设备 AI 工作空间（Private Multi-Device AI Workspace）」。** MobiHop 将四项能力整合进一套可完全自托管的产品：

- **端到端加密 P2P 私有网**：无需公网 IP、无需强制云中转即可跨网络连接设备；优先 P2P 直连，直连不可用时自动经盲中继兜底。
- **跨设备 AI 终端 / WebUI 工作台（远程智能体）**：在浏览器或桌面控制台中发起并接管跨设备终端会话与 AI 智能体工作区。
- **安全的跨机 MCP 工具联邦（智能体协同）**：在显式白名单、审批、限时租约与审计记录的约束下，联邦多台机器上的 MCP 工具。
- **统一可追溯的风险分级防护（安全）**：网络访问、文件操作、远程会话与智能体动作共用同一套安全模型，提供风险分级、二次确认与操作审计。

插件中心可基于组网基础设施自由扩展插件。内置插件中，**中继部署** 支持一键部署完全免费的私有 Cloudflare 盲中继与云监测台、服务器中继及自托管控制台；**远程桌面** 提供加密网络上的跨设备桌面控制，支持多会话查看、键鼠/剪贴板/文件互传、系统音频与一次性协助码；**文件传输** 提供双栏拖拽传输、递归断点续传、整文件 SHA-256 校验、单向同步、按设备权限与审计记录。

> **官方指南：** [简体中文指南](docs/guide/zh/README.md) · [English guide](docs/guide/en/README.md) · [完整文档索引](docs/README.md)

## 产品概览

![MobiHop 深色主题概览控制台](docs/assets/screenshots/zh/01-overview-topology.webp)

| 亮色主题 | 移动端视图 | 快速面板（`/gui`） |
| ---- | ----- | ------------ |
| ![MobiHop 亮色主题概览](docs/assets/screenshots/zh/02-overview-topology-light.webp) | ![MobiHop 移动端概览](docs/assets/screenshots/zh/25-overview-mobile.webp) | ![MobiHop 快速面板概览](docs/assets/screenshots/zh/26-gui-overview.webp) |

截图由真实界面在 Mock 演示模式下自动生成，不包含真实节点地址或凭据。

## 核心特性

- **P2P 优先的 Mesh 组网**：UDP 打洞与 WSS 传输，直连失败自动中继，多跳转发与路径故障切换，提供虚拟 IP 分配与邀请加入流程。

- **后量子混合加密**：Noise IKpsk2 + ChaCha20-Poly1305，可选 X25519 + ML-KEM-768 混合握手；中继只看到加密帧与路由元数据。

- **完全可自托管**：可自建控制面与盲中继，也可选 Cloudflare Workers 边缘节点配合签名优选 IP 清单；不绑定厂商托管网络。

- **跨平台**：Windows / Linux 桌面端、macOS Universal 应用、Linux CLI/ARM、群晖 DSM root 安装包、多架构 Docker 节点、Android 原生 App 与预编译 npm CLI。

- **可扩展插件平台**：沙箱插件、Ed25519 签名与本地信任链、索引 v2 插件市场、无生命周期脚本的 npm 插件安装，以及文件传输、中继部署、远程桌面三个官方插件。

- **AI 智能体协同**：内置 MCP 服务、智能体协同页与远程智能体会话/终端。

- **双语控制台**：完整 WebUI、快速面板、插件窗口与桌面托盘菜单均支持 `zh-CN` 与 `en-US`。

## 3 分钟快速开始

### 桌面端 / Web 控制台

1. 在两台设备上安装 MobiHop 并打开快速面板。
2. 在设备 A 创建网络并启动节点。
3. 点击「邀请设备」，通过安全渠道把邀请链接发给设备 B。
4. 在设备 B 粘贴链接加入并启动节点，再用 `ping` 验证双方虚拟 IP 互通。

邀请链接包含入网凭据，请当作密码保管。图文步骤见 [快速开始 · 图形界面](docs/guide/zh/01-getting-started/quickstart-gui.md)。

### CLI / 无桌面设备

```bash
# @mobihop/cli 发布后可用；也可使用安装包或从源码构建
npm install -g @mobihop/cli

mobihop keygen --data-dir ~/.mobihop
sudo mobihop up --config ~/.mobihop/node.toml
mobihop status --json
```

`mobihop` 需要管理员（Windows）或 root / `CAP_NET_ADMIN`（Linux/macOS）权限来创建 TUN 接口。详见 [快速开始 · 命令行](docs/guide/zh/01-getting-started/quickstart-cli.md) 与 [CLI 参考](docs/guide/zh/05-security-and-reference/cli-reference.md)。

### Docker 节点

```bash
MOBIHOP_IMAGE=ghcr.io/xmwengxing/mobihop-node:<version> \
  docker compose -f deploy/docker-compose.node.yml up -d
```

请将 `<version>` 替换为实际发布标签。节点使用 host 网络、`/dev/net/tun` 与 `NET_ADMIN`，首次启动为未入网状态，控制台位于 `http://<宿主机IP>:19900/`。离线环境请加载 `MobiHop-<version>-docker-<arch>.tar` 镜像并把 `MOBIHOP_IMAGE` 指向本地标签。详见 [Docker 与 NAS](docs/guide/zh/04-self-hosting-and-ops/docker-and-nas.md)。

> **Beta 版本：** MobiHop 以 Beta 预发布形态分发，最新版本、下载文件与校验值请见 Releases 页面。

## 安装矩阵

| 平台 | 产物 / 安装方式 | 签名与说明 |
|---|---|---|
| Windows 10/11 x64 | `MobiHop-<version>-windows-setup.exe`（NSIS）或 `MobiHop-<version>-windows-x64.zip`；含服务、托盘、Wintun 与内置插件 | 未配置商业签名证书时未签名，请核对 `SHA256SUMS`。 |
| Windows 11 ARM64 | `MobiHop-<version>-windows-arm64-setup.exe`（NSIS；ARM64 核心 + 桌面托盘 + Wintun；内置插件为 Windows x64 包） | 未配置商业签名证书时未签名，请核对 `SHA256SUMS`；暂不提供 `win32-arm64` 的 npm CLI 包。 |
| macOS 13+（Intel + Apple Silicon） | `MobiHop-<version>-macos-universal.dmg` 或 `.tar.gz`（Universal `MobiHop.app` + LaunchDaemon + 托盘代理） | 未配置 Apple 签名与公证凭据时为 ad-hoc 签名、未公证，首次打开可能需右键 → 打开。 |
| Linux amd64 | `MobiHop-<version>-linux-amd64.deb` 或 `.tar.gz`（CLI + 桌面托盘 + systemd + 3 个内置插件） | 未签名包，请核对 `SHA256SUMS`。 |
| Linux armhf（armv7） | `MobiHop-<version>-linux-armhf.deb`（CLI-only，glibc ≥ 2.28，systemd） | 未签名 deb。另提供 Linux arm64 CLI 构建。 |
| 群晖 DSM 7.x | `MobiHop-<version>-dsm-{armv7,amd64,arm64}.tar.gz`（root 安装脚本包） | DSM 7 不允许未签名 root `.spk` 套件，因此不发布 `.spk`。 |
| Docker（amd64 / arm64 / armv7） | GHCR `ghcr.io/xmwengxing/mobihop-node:<version>` 或离线 `MobiHop-<version>-docker-<arch>.tar` | 多架构镜像；最小镜像不含插件与智能体执行器。 |
| Android 8.0+ | `MobiHop-<version>-android.apk`（配置 Android keystore 凭据时 release 签名）或 debug 回退包 | 仅侧载分发；debug 回退包非 release 签名。 |
| npm CLI | `@mobihop/cli@<version>` + 6 个平台子包（`win32-x64`、`linux-x64/arm64/armv7`、`darwin-x64/arm64`） | 零生命周期脚本，平台二进制经 `optionalDependencies` 内置；Beta 版本使用 `next` dist-tag。 |
| 暂不支持 | iOS、HarmonyOS、OpenWrt | 本版本暂不支持。 |

请将 `<version>` 替换为所安装的发布标签；npm 的 Beta 版本使用 `next` dist-tag。全部发布产物均来自打了 tag 的提交，并附带 `SHA256SUMS`、SPDX/CycloneDX SBOM 与第三方许可证清单。

## 竞品对比

依据各项目的公开官网、官方仓库与官方文档整理；公开信息可能变化，做选型决策前请再次核实。**Moonlight 是远程桌面/游戏串流工具，不是组网 VPN**，此处仅作为远程桌面能力的诚实对照。

| 对比维度 | MobiHop | Tailscale | ZeroTier | EasyTier | Moonlight |
|---|---|---|---|---|---|
| 定位与协议 | 自研 Noise IKpsk2 + ML-KEM-768 混合握手；UDP + WSS；P2P、多跳 Mesh、盲中继 | WireGuard Mesh VPN + DERP 中继；官方协调服务闭源 | 自研 VL1/VL2 虚拟以太网（二层）；端到端加密；根节点中继兜底 | Rust 自研去中心化 Mesh VPN；支持 WireGuard/AES-GCM 与 Noise 安全模式；UDP/TCP/WSS | 基于 Sunshine/GameStream 的远程桌面/游戏串流客户端；非组网 VPN |
| 许可证 | AGPL-3.0-only（全自研） | 客户端/守护进程 BSD-3-Clause；官方协调服务闭源（社区 Headscale 为独立项目） | Agent 为 MPL-2.0；Controller 为 source-available，非商业免费、商业使用需授权 | LGPL-3.0（部分历史包元数据仍标 Apache-2.0） | GPL-3.0 |
| 完全自托管 | ✅ 控制面 + 盲中继 + 可选 Cloudflare Workers 边缘 | ⚠️ 官方控制面不可自托管；可用社区 Headscale 替代 | ⚠️ Controller 可自托管（商业使用需授权）；私有 Roots/Moon 已弃用或仅企业合作 | ✅ 无强制中心服务；可自建共享节点/中继 | 不适用（主机端 Sunshine 自建；无控制面） |
| P2P 直连 + 多跳 Mesh | ✅ UDP/WSS 打洞、直连失败自动中继、多跳 Mesh 与故障切换 | P2P 直连 + DERP 中继；无同类多跳 Mesh 转发 | P2P 直连 + Roots 中继；无同类多跳 Mesh 转发 | ✅ P2P 直连、共享节点中继、多路径与故障切换 | 不适用；可经局域网/公网/VPN 连接主机 |
| 后量子混合握手 | ✅ X25519 + ML-KEM-768 | ⚠️ 部分：近期版本在更新后的对等端之间为数据面增加 ML-KEM-768 混合握手；控制面等未覆盖 | ❌ 公开文档未提供；VL1 当前不提供前向保密 | ❌ 公开文档未见后量子混合握手 | ❌ 不适用（依赖底层网络/串流协议） |
| 零知识边缘中继（如 Cloudflare Workers） | ✅ 自建 Cloudflare Workers 零知识边缘盲中继（可选 WSS 边缘房间） | ❌ 无同类 Cloudflare Workers 零知识优选边缘方案 | ❌ Roots 对中继流量加密，但无同类 Cloudflare Workers 零知识优选边缘方案 | ❌ 共享节点可加密中继，但无同类 Cloudflare Workers 零知识优选边缘方案 | 不适用 |
| 插件市场 / npm 插件 | ✅ 沙箱插件、Ed25519 签名信任链、插件市场索引、npm 插件安装 | ❌ 无同类沙箱插件市场 | ❌ | ❌ | ❌ |
| AI 智能体协同（MCP / 远程终端） | ✅ 内置 MCP 服务、智能体协同、远程会话与终端 | ⚠️ 可连接 AI 工作负载与远程访问；无内置同类 MCP 编排或远程会话工作台 | ❌ 无内置同类能力 | ❌ 无内置同类能力 | ❌ 仅远程画面串流，不含智能体编排 |
| 远程桌面 / 串流 | ✅ 官方远程桌面插件（浏览器查看器；受平台权限限制） | ⚠️ 可经 Tailnet 使用系统或第三方客户端访问 RDP/SSH | ⚠️ 可经虚拟二层网络使用第三方客户端访问 RDP/VNC | ⚠️ 可经虚拟网络使用第三方远程桌面客户端 | ✅ 配合 Sunshine 或兼容主机实现低延迟游戏/桌面串流 |
| 移动端支持 | Android 8.0+（暂不支持 iOS） | iOS / Android | iOS / Android | 官方 Android 客户端；另有原生 iOS 客户端，App Store 可用性因地区而异 | iOS / Android 及更多客户端 |
| 成熟度 / 外部安全审计 | 早期 Beta 阶段，待第三方独立审计 | 高（成熟商业产品） | 高（2020 年 Trail of Bits 协议/密码学评审） | 中（活跃社区；公开资料未见完整第三方安全审计） | 成熟社区项目（游戏串流，非 VPN） |

## 内置插件

安装包随附三款官方内置插件，可在插件中心按需启用，也可基于组网基础设施扩展更多插件：

- **文件传输**：双栏、类 FTP 的文件浏览器，支持拖拽多选上传/下载、递归文件夹传输、断点续传与整文件 SHA-256 校验；同时提供单向文件夹同步、按设备设置的读/写/删除权限、冲突策略、回收站与审计记录。传输流量走加密的 MobiHop 虚拟网络。
- **中继部署**：只随安装包内置分发的原生插件（外部市场索引拦截同名包，并以 `expose_to_agent = false` 不向智能体/MCP 桥暴露工具）。提供三步引导创建 Cloudflare 盲中继（Worker + D1 + 自定义域 + Cron + 监测面板，可选保留监测台的纯信令模式）、生成自包含 VPS 安装脚本（编译期内嵌 systemd unit、可选显式源码构建、准入令牌只写回填）并解析粘贴已有输出。云端写操作走只读计划预检 + 宿主一次原生确认 + 服务端单次 `approvalId` 票据，在单一有界队列 Companion（4 并发 + 16 排队、资源互斥、安全点取消补偿、重启中断恢复）中执行；新监测密码以单次句柄交接、只在宿主顶层弹窗展示，不进插件页面或作业结果。内置按目标域名与端口分区的优选 IP 探测（SSRF 与 `/health` 身份核验、跨域固定拦截）、上次到达点变更撤销（保留原监测令牌）以及快速面板只读摘要边界。
- **远程桌面**：在加密的 MobiHop 网络上查看并控制远程桌面，支持多会话并行查看、运行时多屏与画质切换、键鼠/剪贴板/文件互传、系统音频与一次性协助码；提供原生查看器窗口或浏览器查看器，支持按设备访问密码、隐私屏与操作审计。可用功能因操作系统而异，详见插件页面。

## 插件生态与官方文档

- **官方中文/英文指南（每语言 29 篇正文）：** [简体中文](docs/guide/zh/README.md) · [English](docs/guide/en/README.md)

- **插件市场：** 索引 v2 模板与校验脚本位于 [`packaging/plugin-marketplace/`](packaging/plugin-marketplace/)；插件开发文档见 [官方指南](docs/guide/zh/03-agents-and-plugins/plugin-authoring.md) 与 [Manifest Schema](docs/mhop-plugin.schema.json)。

- **官方内置插件：** 文件传输（[指南](docs/guide/zh/03-agents-and-plugins/plugin-file-transfer.md)）、中继部署（[指南](docs/guide/zh/03-agents-and-plugins/plugin-relay-deploy.md)）、远程桌面（[指南](docs/guide/zh/03-agents-and-plugins/plugin-remote-desktop.md)）。

- **技术参考：** [官方指南](docs/guide/zh/README.md) · [路线图](docs/ROADMAP.md) · [平台支持矩阵](docs/PLATFORM_MATRIX.md) · [Manifest Schema](docs/mhop-plugin.schema.json)。

## 安全边界与非目标

- **默认不是全局隧道 VPN：** MobiHop 不替换默认路由；需要全局出口时显式配置 Exit Node（默认 fail-closed）。

- **暂不提供公网服务暴露 / 类 Funnel 能力。** iOS、HarmonyOS 与 OpenWrt 暂不支持。

- **绝不伪造签名：** 未配置商业证书/密钥时，Windows 为未签名构建，macOS 为 ad-hoc 签名，Android 回退为可验证的 debug APK；请核对 `SHA256SUMS`，有疑虑时优先从源码构建。

- **早期版本安全状态：** MobiHop 仍处于 Beta 阶段，尚未完成独立第三方安全审计。

- **盲中继保护载荷但不隐藏所有元数据：** 中继无法解密业务流量，但可观察地址、时序等路由元数据；如有要求请自建控制面与中继。

- **AI 智能体能力具有高权限：** MCP 工具、本机执行与远程桌面需要显式配置和平台授权；向不可信智能体开放前请先审阅权限。

- **Docker 最小镜像：** 不包含内置插件与智能体执行器 API；需要这些能力时请使用完整安装包。

- **平台支持：** 各平台/架构的支持分级与限制见上方安装矩阵与[平台支持矩阵](docs/PLATFORM_MATRIX.md)。

## 从源码构建、贡献与许可证

环境要求：使用 [`rust-toolchain.toml`](rust-toolchain.toml) 指定的 Rust 工具链、Node.js ≥ 20，以及平台 TUN 依赖。

```bash
cd ui && npm ci && npm run build && cd ..
cargo build --release --bin mobihop
```

欢迎通过 GitHub Issues 与 Pull Request 参与贡献。请勿提交任何密钥、令牌、证书、凭据或私钥。

项目采用 [GNU Affero General Public License v3.0（AGPL-3.0-only）](LICENSE) 许可证。发布物附带 SPDX 2.3 与 CycloneDX SBOM 及第三方许可证清单。Windows 安装包内置未修改的官方签名 `wintun.dll` 及原始许可证/声明文件；该 DLL 不入 Git。
