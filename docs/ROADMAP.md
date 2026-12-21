# MobiHop 路线图

## 当前版本：0.3.0-beta.2

- 自研混合后量子握手（X25519 + ML-KEM-768）与端到端加密 Mesh 虚拟网络
- Windows、Linux、macOS 桌面端与 Android 客户端
- 自托管控制面、盲中继、Cloudflare Workers 边缘可选，以及纯信令模式
- 三个官方内置插件：文件传输、中继部署、远程桌面
- 插件市场、Ed25519 签名信任链、npm CLI 分发与双语官方指南

## 后续方向

- 推进组网内核演进：每路径 DPLPMTUD 与 TCP MSS 钳制、并发打洞与认证重绑定、统一 QoS 选路闭环与 Peer Relay、端到端 QoS 加权 DRR 队列、跨平台批处理与并发 AEAD、Digest-First 反熵与千节点级路由计算
- 扩充平台适配与真实跨网硬件验证覆盖（含多流满载 A/B 与移动端低功耗实测）
- 增强网络体检、远程会话与插件生态体验
- 持续完善文档、可访问性与发布自动化
- 计划在正式版本前完成独立第三方安全审计

具体交付节奏以正式发布说明为准。

# MobiHop Roadmap

## Current release: 0.3.0-beta.2

- Self-developed hybrid post-quantum handshake (X25519 + ML-KEM-768) and end-to-end encrypted mesh VPN
- Windows, Linux, and macOS desktop apps plus an Android client
- Self-hosted control plane, blind relay, optional Cloudflare Workers edge, and signaling-only mode
- Three official bundled plugins: File Transfer, Relay Deploy, and Remote Desktop
- Plugin marketplace, Ed25519 signature trust chain, npm CLI distribution, and bilingual official guides

## Next

- Core networking evolution: per-path DPLPMTUD and TCP MSS clamping, concurrent hole punching and authenticated rebinding, unified QoS path selection and Peer Relay, end-to-end QoS weighted DRR queues, cross-platform batching and parallel AEAD, Digest-First anti-entropy, and 1000-node routing scalability
- Broaden platform coverage and real cross-network hardware validation (including loaded A/B benchmarks and mobile idle power tests)
- Improve network diagnostics, remote sessions, and the plugin ecosystem
- Continue improving documentation, accessibility, and release automation
- Complete an independent third-party security audit before the stable release

Specific delivery timing follows the official release notes.