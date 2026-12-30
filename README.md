<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="ui/src/assets/brand/lockup-horizontal.svg">
    <source media="(prefers-color-scheme: light)" srcset="ui/src/assets/brand/lockup-horizontal-on-light.svg">
    <img src="ui/src/assets/brand/lockup-horizontal.svg" alt="MobiHop" width="360">
  </picture>
</h1>

<p align="center"><strong>Boundless connectivity · 无界互联</strong></p>
<p align="center"><strong>English</strong> | <a href="README.zh-CN.md">简体中文</a></p>

[![CI](https://github.com/xmwengxing/MobiHop/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/xmwengxing/MobiHop/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/@mobihop%2Fcli?label=npm)](https://www.npmjs.com/package/@mobihop/cli)
[![GHCR](https://img.shields.io/badge/GHCR-mobihop--node-2496ED?logo=docker&logoColor=white)](https://github.com/xmwengxing/MobiHop/pkgs/container/mobihop-node)
[![License](https://img.shields.io/badge/license-AGPL--3.0--only-blue.svg)](LICENSE)
[![Platforms](https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20macOS%20%7C%20Android-1f6feb)](#installation-matrix)

**One encrypted virtual LAN across networks.** MobiHop connects computers, NAS devices, and servers behind different NATs and carriers into a single end-to-end encrypted mesh network. It prefers direct P2P links, falls back automatically to blind relays, and supports multi-hop routing, LAN subnet access, and explicit exit nodes. The protocol, data plane, and control plane are self-developed and can be fully self-hosted.

**A Private Multi-Device AI Workspace for individual developers and small engineering teams.** MobiHop brings four capabilities together in one self-hostable product:

- **End-to-end encrypted P2P private network** — connect devices across networks with no public IP and no mandatory cloud relay; direct P2P is preferred, with automatic blind-relay fallback when direct connectivity is unavailable.
- **Cross-device AI terminal and WebUI workbench (Remote Agents)** — open and manage terminal sessions and AI agent workspaces across your devices from a browser or the desktop console.
- **Secure cross-machine MCP tool federation (Agent Collaboration)** — federate MCP tools across machines under explicit allowlists, approvals, time-bounded leases, and audit trails.
- **Unified, traceable risk-tiered protection (Security)** — network access, file operations, remote sessions, and agent actions share one security model with risk grading, confirmation, and auditability.

The Plugin Center extends the same encrypted network freely with plugins built on its infrastructure. Bundled plugins include **Relay Deploy** — one-click deployment of a completely free private Cloudflare blind relay with a cloud monitoring dashboard, VPS relays, and a self-hosted control console; **Remote Desktop** — encrypted cross-device desktop control with multi-session viewing, keyboard/mouse, clipboard and file transfer, system audio, and one-time assistance codes; and **File Transfer** — two-pane drag-and-drop transfer with recursive resumable copies, whole-file SHA-256 verification, one-way sync, per-device permissions, and audit logs.

> **Official guide:** [English guide](docs/guide/en/README.md) · [简体中文指南](docs/guide/zh/README.md) · [All documentation](docs/README.md)

## Overview

![MobiHop overview dashboard in dark theme](docs/assets/screenshots/en/01-overview-topology.webp)

| Light theme | Mobile view | Quick Panel (`/gui`) |
|---|---|---|
| ![MobiHop overview in light theme](docs/assets/screenshots/en/02-overview-topology-light.webp) | ![MobiHop overview on mobile](docs/assets/screenshots/en/25-overview-mobile.webp) | ![MobiHop Quick Panel overview](docs/assets/screenshots/en/26-gui-overview.webp) |

Screenshots are generated in Mock demo mode from the real UI and contain no live node addresses or credentials.

## Core features

- **P2P-first mesh networking** — UDP hole punching and WSS transport, automatic relay fallback, multi-hop forwarding, path failover, and virtual IP / invite flows.
- **Post-quantum hybrid encryption** — Noise IKpsk2 with ChaCha20-Poly1305 plus optional X25519 + ML-KEM-768 hybrid handshakes; relays only see encrypted frames and routing metadata.
- **Self-hosted by design** — run your own control plane and blind relay, or optionally use a Cloudflare Workers edge with a signed preferred-IP manifest. No lock-in to a vendor-managed network.
- **Cross-platform** — Windows and Linux desktops, macOS Universal app, Linux CLI/ARM, Synology DSM root package, multi-arch Docker node, Android native app, and a precompiled npm CLI.
- **Extensible plugin platform** — sandboxed plugins with Ed25519 signatures and a local trust chain, an index v2 plugin marketplace, npm plugin installation without lifecycle scripts, and official File Transfer, Relay Deploy, and Remote Desktop plugins.
- **AI agent collaboration** — built-in MCP server, agent hub, and remote agent sessions/terminal from the console.
- **Bilingual console** — `zh-CN` and `en-US` UI across the full WebUI, Quick Panel, plugin windows, and desktop tray menu.

## Quick start in 3 minutes

### Desktop / Web console

1. Install MobiHop on two devices and open the Quick Panel.
2. On device A, create a network and start the node.
3. Choose **Invite device** and send the invite link over a secure channel.
4. On device B, paste the link to join and start the node, then verify connectivity with `ping` against the peer virtual IP.

The invite link contains network credentials—treat it like a password. See [Quick start · GUI](docs/guide/en/01-getting-started/quickstart-gui.md) for screenshots and details.

### CLI / headless

```bash
# Once @mobihop/cli is published (or use an installer / source build)
npm install -g @mobihop/cli

mobihop keygen --data-dir ~/.mobihop
sudo mobihop up --config ~/.mobihop/node.toml
mobihop status --json
```

`mobihop` requires Administrator (Windows) or root / `CAP_NET_ADMIN` (Linux/macOS) to create the TUN interface. See [Quick start · CLI](docs/guide/en/01-getting-started/quickstart-cli.md) and [CLI reference](docs/guide/en/05-security-and-reference/cli-reference.md).

### Docker node

```bash
MOBIHOP_IMAGE=ghcr.io/xmwengxing/mobihop-node:<version> \
  docker compose -f deploy/docker-compose.node.yml up -d
```

Replace `<version>` with a published release tag. The node uses host networking with `/dev/net/tun` and `NET_ADMIN`, starts unconfigured, and serves its console at `http://<host-ip>:19900/`. For air-gapped hosts, load the offline `MobiHop-<version>-docker-<arch>.tar` image and point `MOBIHOP_IMAGE` at the loaded tag. See [Docker & NAS](docs/guide/en/04-self-hosting-and-ops/docker-and-nas.md).

> **Beta release:** MobiHop is distributed as a beta release. The latest version, downloads, and checksums are available on the Releases page.

## Installation matrix

| Platform | Artifact / install | Signing & notes |
|---|---|---|
| Windows 10/11 x64 | `MobiHop-<version>-windows-setup.exe` (NSIS) or `MobiHop-<version>-windows-x64.zip`; includes service, tray, Wintun, and bundled plugins | Unsigned unless commercial signing is configured; verify with `SHA256SUMS`. |
| Windows 11 ARM64 | `MobiHop-<version>-windows-arm64-setup.exe` (NSIS; ARM64 core + desktop tray + Wintun; bundled plugins are the Windows x64 packages) | Unsigned unless commercial signing is configured; verify with `SHA256SUMS`; no npm CLI package for `win32-arm64`. |
| macOS 13+ (Intel + Apple Silicon) | `MobiHop-<version>-macos-universal.dmg` or `.tar.gz` (Universal `MobiHop.app` + LaunchDaemon + tray agent) | Ad-hoc signed and not notarized unless Apple signing credentials are configured; first launch may require right-click → Open. |
| Linux amd64 | `MobiHop-<version>-linux-amd64.deb` or `.tar.gz` (CLI + desktop tray + systemd + 3 bundled plugins) | Unsigned package; verify with `SHA256SUMS`. |
| Linux armhf (armv7) | `MobiHop-<version>-linux-armhf.deb` (CLI-only, glibc ≥ 2.28, systemd) | Unsigned deb. Linux arm64 CLI build is also available. |
| Synology DSM 7.x | `MobiHop-<version>-dsm-{armv7,amd64,arm64}.tar.gz` (root install script package) | DSM 7 does not allow unsigned root `.spk` packages, so no `.spk` is shipped. |
| Docker (amd64 / arm64 / armv7) | GHCR `ghcr.io/xmwengxing/mobihop-node:<version>` or offline `MobiHop-<version>-docker-<arch>.tar` | Multi-arch image; minimal image excludes plugins and agent executors. |
| Android 8.0+ | `MobiHop-<version>-android.apk` (release-signed when Android keystore credentials are configured) or debug fallback | Sideload distribution only; debug fallback is not release-signed. |
| npm CLI | `@mobihop/cli@<version>` + 6 platform packages (`win32-x64`, `linux-x64/arm64/armv7`, `darwin-x64/arm64`) | Zero lifecycle scripts; platform binaries via `optionalDependencies`; beta versions use the `next` dist-tag. |
| Not supported yet | iOS, HarmonyOS, OpenWrt | Not supported in this release. |

Replace `<version>` with the release tag you are installing; beta releases use the `next` dist-tag on npm. All release assets are built from a tagged commit and accompanied by `SHA256SUMS`, SPDX/CycloneDX SBOMs, and third-party license notices.

## Comparison with other projects

Based on each project's public website, official repository, and official documentation. Public facts change; re-check before making a decision. **Moonlight is a remote desktop / game streaming client, not a mesh VPN**, and is included only as an honest comparison for remote desktop capability.

| Dimension | MobiHop | Tailscale | ZeroTier | EasyTier | Moonlight |
|---|---|---|---|---|---|
| Positioning & protocol | Self-developed Noise IKpsk2 + ML-KEM-768 hybrid handshake; UDP + WSS; P2P, multi-hop mesh, blind relay | WireGuard mesh VPN + DERP relay; official coordination service is closed source | Self-developed VL1/VL2 virtual Ethernet (Layer 2); end-to-end encrypted; root relay fallback | Rust self-developed decentralized mesh VPN; WireGuard/AES-GCM and Noise secure mode; UDP/TCP/WSS | Remote desktop / game streaming client using Sunshine/GameStream; not a networking VPN |
| License | AGPL-3.0-only (self-developed) | Client/daemon BSD-3-Clause; official coordination server proprietary (community Headscale is separate) | Agent MPL-2.0; Controller is source-available, free for non-commercial use and licensed for commercial use | LGPL-3.0 (official license page reports LGPL-3.0; some older package metadata still says Apache-2.0) | GPL-3.0 |
| Fully self-hosted | ✅ Control plane + blind relay + optional Cloudflare Workers edge | ⚠️ Not for the official control plane; community Headscale is an alternative | ⚠️ Controller can be self-hosted (commercial use requires a license); private roots/moons are deprecated or enterprise-only | ✅ No mandatory central service; shared nodes/relays can be self-hosted | N/A (host-side Sunshine is self-hosted; no control plane) |
| P2P direct + multi-hop mesh | ✅ UDP/WSS NAT traversal, automatic relay fallback, multi-hop mesh and failover | P2P direct + DERP relay; no equivalent multi-hop mesh forwarding | P2P direct + Roots relay; no equivalent multi-hop mesh forwarding | ✅ P2P direct, shared-node relay, multi-path and failover | N/A; connects to a host over LAN/WAN/VPN |
| Post-quantum hybrid handshake | ✅ X25519 + ML-KEM-768 | ⚠️ Partial: recent versions add ML-KEM-768 hybrid handshakes between updated peers on the data plane; control plane etc. not covered | ❌ Not provided in public docs; VL1 currently has no forward secrecy | ❌ Not found in public docs | ❌ N/A (depends on the underlying network/streaming protocol) |
| Zero-knowledge edge relay (e.g. Cloudflare Workers) | ✅ Self-hosted Cloudflare Workers blind edge relay (optional WSS edge room) | ❌ No equivalent Cloudflare Workers zero-knowledge preferred-edge scheme | ❌ Roots relay encrypted traffic, but no equivalent Cloudflare Workers zero-knowledge preferred-edge scheme | ❌ Shared nodes can relay encrypted traffic, but no equivalent Cloudflare Workers zero-knowledge preferred-edge scheme | N/A |
| Plugin marketplace / npm plugins | ✅ Sandboxed plugins, Ed25519 signature trust chain, marketplace index, npm plugin install | ❌ No equivalent sandboxed plugin marketplace | ❌ | ❌ | ❌ |
| AI agent collaboration (MCP / remote terminal) | ✅ Built-in MCP server, agent hub, remote sessions and terminal | ⚠️ Can connect AI workloads and remote access; no built-in equivalent MCP orchestration or remote-session workbench | ❌ No built-in equivalent | ❌ No built-in equivalent | ❌ Remote screen streaming only; no agent orchestration |
| Remote desktop / streaming | ✅ Official Remote Desktop plugin (browser viewer; platform permissions apply) | ⚠️ RDP/SSH over the tailnet via system or third-party clients | ⚠️ RDP/VNC over the virtual Layer 2 network via third-party clients | ⚠️ Remote desktop over the virtual network via third-party clients | ✅ Low-latency game/desktop streaming with Sunshine or compatible hosts |
| Mobile platforms | Android 8.0+ (iOS not supported yet) | iOS / Android | iOS / Android | Official Android client; a separate native iOS client exists with regional App Store availability | iOS / Android and many more clients |
| Maturity / external security audit | Early-stage beta; awaiting independent third-party audit | High (mature commercial product) | High (2020 Trail of Bits protocol/cryptography review) | Medium (active community; no full third-party audit found in public materials) | Mature community project (game streaming, not a VPN) |

## Bundled plugins

Three official bundled plugins ship with the installers and can be enabled on demand from the Plugin Center, which can also be extended freely with plugins built on the mesh:

- **File Transfer**: a two-pane, FTP-style file browser with drag-and-drop multi-select upload/download, recursive folder transfer, resumable transfers, and whole-file SHA-256 verification. It also provides one-way folder sync, per-device read/write/delete permissions, conflict policies, a trash folder, and an audit trail. Traffic stays on the encrypted MobiHop virtual network.
- **Relay Deploy**: a bundled-only native plugin (hidden from external market indexes and not exposed to MCP/agent bridges via `expose_to_agent = false`) with a guided 3-step wizard for Cloudflare blind relays (Worker + D1 + custom domain + Cron + monitoring dashboard, optional signaling-only mode with dashboard retained), self-contained VPS scripts (embedded systemd unit, optional explicit source build, write-only token apply), and parsing/pasting existing relay output. Cloud writes run as read-only preflight plans confirmed once in a native host dialog and authorized by single-use server tickets (`approvalId`), executed on one bounded-queue Companion (4 concurrent + 16 queued, target locks, cooperative cancellation with compensation, restart recovery). New monitor passwords stay out of job results and plugin pages: they are wrapped in single-use handles and revealed only in a top-level host modal. Includes domain/port-partitioned preferred IP probing with SSRF and `/health` identity guards, cross-domain pinning protection, undo of the last endpoint apply (keeping `monitoring_token`), and a read-only summary boundary in the GUI Quick Panel.
- **Remote Desktop**: view and control a remote desktop over the encrypted MobiHop network, with multiple parallel viewers, runtime multi-monitor and quality switching, keyboard/mouse, clipboard and file transfer, system audio, and one-time assistance codes. It offers native viewer windows or a browser viewer, with per-device access passwords, privacy screen, and operation auditing. Available features vary by operating system as shown on the plugin page.

## Plugin ecosystem and documentation

- **Official guide (bilingual, 29 pages per language):** [English](docs/guide/en/README.md) · [简体中文](docs/guide/zh/README.md)
- **Plugin market:** index v2 template and validation scripts live in [`packaging/plugin-marketplace/`](packaging/plugin-marketplace/); plugin authoring is documented in the [official guide](docs/guide/en/03-agents-and-plugins/plugin-authoring.md) and [Manifest Schema](docs/mhop-plugin.schema.json).
- **Official bundled plugins:** File Transfer ([guide](docs/guide/en/03-agents-and-plugins/plugin-file-transfer.md)), Relay Deploy ([guide](docs/guide/en/03-agents-and-plugins/plugin-relay-deploy.md)), Remote Desktop ([guide](docs/guide/en/03-agents-and-plugins/plugin-remote-desktop.md)).
- **Technical references:** [Official guide](docs/guide/en/README.md) · [Roadmap](docs/ROADMAP.md) · [Platform support matrix](docs/PLATFORM_MATRIX.md) · [Manifest Schema](docs/mhop-plugin.schema.json).

## Security boundaries and non-goals

- **Not a full-tunnel VPN by default:** MobiHop does not replace the default route; use an exit node explicitly (default fail-closed).
- **No public ingress / Funnel-like service yet.** iOS, HarmonyOS, and OpenWrt are not supported yet.
- **No silent fake signatures:** without commercial certificates/keys, Windows builds are unsigned, macOS builds are ad-hoc signed, and Android falls back to a verifiable debug APK. Verify `SHA256SUMS` and prefer building from source when in doubt.
- **Early-stage security:** MobiHop is still in beta and has not completed an independent third-party security audit.
- **Blind relays protect payload, not all metadata:** relays cannot decrypt business traffic, but can observe routing metadata such as addresses and timing. Self-host the control plane and relays if that matters to you.
- **AI agent features are privileged:** MCP tools, local host execution, and Remote Desktop require explicit configuration and platform permissions; review permissions before exposing them to untrusted agents.
- **Docker minimal image:** excludes bundled plugins and agent executor APIs; use the full installer when you need them.
- **Platform support:** check the installation matrix above and the [Platform support matrix](docs/PLATFORM_MATRIX.md) for per-platform / architecture tiers and limitations.

## Building from source, contributing, and license

Requirements: Rust toolchain from [`rust-toolchain.toml`](rust-toolchain.toml), Node.js ≥ 20, and platform TUN dependencies.

```bash
cd ui && npm ci && npm run build && cd ..
cargo build --release --bin mobihop
```

Contributions are welcome via GitHub issues and pull requests. Do not commit secrets, tokens, certificates, credentials, or private keys.

Licensed under the [GNU Affero General Public License v3.0 only (AGPL-3.0-only)](LICENSE). Release artifacts include SPDX 2.3 and CycloneDX SBOMs plus third-party license notices. Windows installers bundle the unmodified official signed `wintun.dll` with its original license and notice; the DLL is not stored in Git.
