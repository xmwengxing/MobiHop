# Platform Support Matrix

This document is the source of truth for MobiHop's per-platform and per-architecture support status, build evidence, and platform capability boundaries. It is paired with the machine-readable change-impact map in [`tools/platform-impact.json`](../tools/platform-impact.json), which `tools/phase-gate.ps1` consumes.

- User-facing installation summaries live in [`README.md`](../README.md) and [`README.zh-CN.md`](../README.zh-CN.md). If they conflict with this document, this document wins and the summary must be fixed.
- Any change to platform `cfg` branches, target-specific dependencies, packaging scripts, or plugin manifests must update this document and `tools/platform-impact.json` in the same change.

## Support tiers

| Tier | Meaning |
|---|---|
| A | Exercised by PR CI compile/test (blocking, or advisory during the ratchet transition) and shipped in releases |
| B | Shipped in releases; PR CI coverage is limited to cross-target checks or absent (release workflow only) |
| C | Not supported |

## Platform matrix

| Platform / architecture | Tier | PR CI compile/test | Release artifacts | Notes |
|---|---|---|---|---|
| Windows x64 | A | `ci.yml`: main workspace (`windows-latest`), desktop, plugins | NSIS installer, portable zip, `@mobihop/cli-win32-x64`, Wintun | Primary local verification host; `tools/gate.ps1` covers the full local gate |
| Windows ARM64 | B | `ci.yml`: `windows-arm64-cross` (advisory) | ARM64 NSIS installer (`aarch64-pc-windows-msvc` core + desktop) | No `@mobihop/cli` win32-arm64 package; bundled plugins in the ARM64 installer are the Windows x64 packages |
| Linux x64 | A | `ci.yml`: main workspace and plugins (`ubuntu-latest`) | Full deb (CLI + desktop tray + 3 bundled plugins), portable tar.gz, Docker `linux/amd64`, DSM amd64, `@mobihop/cli-linux-x64` | Full agent build; kernel NAT and exit proxy supported |
| Linux arm64 | B | `ci.yml`: `platform-gate` strict minimal-CLI cross check (when affected) | Minimal CLI (`--no-default-features`), Docker `linux/arm64`, DSM arm64, `@mobihop/cli-linux-arm64` | No desktop shell, no bundled plugins, no agent executors |
| Linux armv7 (armhf) | B | `ci.yml`: `platform-gate` strict minimal-CLI cross check (when affected) | Minimal CLI (`--no-default-features`), armhf deb, Docker `linux/arm/v7`, DSM armv7, `@mobihop/cli-linux-armv7` | Same scope as Linux arm64; glibc ceiling 2.28 |
| macOS Universal (x86_64 + arm64) | A | `ci.yml`: `macos-core` + plugin macOS rows (advisory) | DMG, portable tar.gz, `@mobihop/cli-darwin-x64` / `@mobihop/cli-darwin-arm64` | Desktop shell, all 3 bundled plugins and LaunchDaemon packaging are built by the macOS release job |
| Android arm64-v8a | A | `ci.yml`: `android` (host clippy, `aarch64-linux-android` check/clippy, Gradle unit tests + lint) + `platform-gate` | APK arm64-v8a | Native core uses the `android` feature of `mobihop-node` |
| Android x86_64 | A | `ci.yml`: `android` (`x86_64-linux-android` check/clippy) + `platform-gate` | APK x86_64 | Same native bridge, emulator-oriented ABI |
| Platform-neutral (WebUI / Edge worker / docs) | A | `ci.yml`: `ui`, `edge`, `docs`, `npm-package`, `mcp` | Embedded in installers or deployed as a Worker | No OS-specific code |
| iOS / HarmonyOS / OpenWrt | C | — | — | Not supported |

## Component matrix

| Component | Windows x64 | Windows ARM64 | Linux x64 | Linux arm64 / armv7 | macOS Universal | Android |
|---|---|---|---|---|---|---|
| Core workspace (`mobihop-node`, `mobihop-cli`, ...) | CI + release | Release | CI + release | Minimal CLI in release | Release | node via `android` feature |
| Agent executors / remote agent | CI + release | Release | CI + release | Not built (minimal CLI) | Release | Remote sessions only via WebView console; no local agent executor |
| Desktop shell (`crates/mhop-desktop`, separate workspace) | CI + release | Release | CI + release | Not built | Release | — |
| File Transfer plugin | CI + release | Release (x64 plugin package) | CI + release | Not built | CI (advisory) + release | Not available (official plugin is a Native Companion) |
| Relay Deploy plugin | CI + release | Release (x64 plugin package) | CI + release | Not built | CI (advisory) + release | — (declarative plugins only) |
| Remote Desktop plugin | CI + release (full) | Release (x64 plugin package) | CI + release (X11 only) | Not built | CI (advisory) + release (permissions required) | Host: —; built-in Android viewer connects to desktop Hosts |
| Web UI (`ui/dist`, embedded by `mhop-rpc`) | Release | Release | CI + release | Minimal CLI + release | Release | WebView console |

## Remote Desktop plugin platform scope

The source manifest (`plugins/remote-desktop/plugin/mhop-plugin.toml`) stays a valid Windows manifest (`supported_os = ["windows"]`, `.exe` entrypoint) for host builds and tests. Platform-specific `supported_os` / `entrypoint` overrides live in `plugins/<plugin>/plugin/platform/{windows,linux,macos}.toml`; each staging script renders the package manifest from the shared source manifest plus the matching fragment using `tools/render-plugin-manifest.sh` (Linux/macOS) or `tools/render-plugin-manifest.ps1` (Windows).

| Capability | Windows | Linux | macOS |
|---|---|---|---|
| Capture | Windows Graphics Capture / DXGI | X11 only (Wayland-only sessions unsupported) | ScreenCaptureKit (Screen Recording permission required) |
| Hardware encoders | NVENC, AMF, Media Foundation | Software encode path | VideoToolbox H.264 |
| Native viewer | Win32 + D3D11/DXGI + Media Foundation (H.264/HEVC/AV1, 4:4:4, HDR10) | GTK3/Cairo + GStreamer (`dlopen` subprocess, H.264/HEVC, `pw-cat`/`pacat`/`aplay` audio; browser fallback when headless/missing libs) | AppKit + VideoToolbox + Metal `CAMetalLayer` subprocess (H.264/HEVC, CGImage fallback, EDR/HDR10, Opus AudioQueue, `NSPasteboard`) |
| Input injection | Supported | Supported (X11) | Requires Accessibility permission |
| System session / Winlogon / lock-screen proxy | Supported | — | — |
| Clipboard / file transfer / audio / microphone | Supported | Platform permissions apply | Text/file/folder/PNG image via `NSPasteboard`; platform permissions apply |
| Gamepad injection | Supported (64-bit) | Supported (64-bit) | Not advertised |
| Audit / consent / one-time assistance codes | Supported | Supported | Supported |

## Android capability scope

Android ships the native core through the `android` feature of `mobihop-node` and hosts a Compose quick panel plus the embedded WebView console. Capabilities that need a desktop process or native plugin companion are shown as explicit degradations in the UI and compatibility page instead of silent no-ops.

| Capability | Android status | Notes / source |
|---|---|---|
| Mesh data plane | Supported | Foreground `VpnService` with TUN, Always-on entry, per-app split routing, subnet/exit routing; IPv4 subnet gateway uses user-nat only |
| Declarative plugins | Supported | Built-in Declarative catalog and sandboxed plugin window/iframe; bundled sample `com.mobihop.android.lan-panel`; enable/config persists in node data |
| WASM / Native Companion plugin hosts | Not available | Plugin center lists only Declarative plugins and states why WASM/Native Companion plugins are unavailable |
| Official Relay Deploy / File Transfer / Remote Desktop plugins on-device | Not available | Official plugins are Native Companion packages; Android does not host them. Remote Desktop is provided by the built-in Android viewer below |
| Remote Desktop viewer | Supported | Built-in `RemoteDesktopActivity` (Compose connect page): assistance codes, same-network peer chips, recent connections, direct host/port, QUIC (default) with TCP fallback, TOFU SPKI confirmation, virtual mouse/keyboard/overlay presets; blank password sends `mesh_trusted`, entered password sends `access_password` |
| Remote Desktop host | Not available | Android does not capture or serve its desktop; it is viewer-only |
| Remote agent | Remote client only | Full console `#remote` opens the session workspace and desktop-shared TUI/WebUI sessions; local CLI agent discovery/execution is disabled with an explicit notice and `本机智能体` tab shows the degradation message |
| File transfer | Not available on Android | No Android native transfer UI; official File Transfer plugin cannot be enabled because Native Companion hosting is unsupported |
| Local exit proxy / kernel-nat / system services / multi-instance / WoL host | Not available | Surfaced as disabled controls/notes in native UI, capabilities API and console |

Treat these columns as the authoritative capability boundary when editing the plugin: Windows-only code must stay behind `cfg(windows)` and every platform must keep a working viewer/host path (or fail explicitly with a clear message, never a silent no-op).

## Known capability degradations

These are intentional platform differences, not bugs. They are surfaced in the product compatibility page and must stay consistent with it.

| Capability | Windows | Linux | macOS | Source |
|---|---|---|---|---|
| Kernel NAT gateway | Returns `kernel-nat 仅支持 Linux` | nftables / iptables backend | Not supported | `crates/mobihop-dataplane/src/platform.rs` |
| user-nat physical LAN gateway | Not supported | Supported | Not supported | `crates/mobihop-dataplane/src/platform.rs` |
| Exit proxy mode (redirect to local proxy) | Not supported (Linux-only; config validation rejects `proxy`) | Supported (nft / iptables redirect) | Not supported (Linux-only; config validation rejects `proxy`) | `crates/mobihop-node/src/config.rs`, `crates/mobihop-dataplane/src/platform.rs`, `docs/guide/*/05-security-and-reference/compatibility.md` |
| GSO/GRO, `recvmmsg` batching | Fallback path | Supported | Unix fallback | `crates/mobihop-transport/src/batch.rs`, `hub.rs` |
| TUN device | Wintun (`wintun.dll`) | `/dev/net/tun` | utun | `crates/mobihop-dataplane/src/tun.rs`, `utun.rs` |
| Service manager | Windows Service | systemd unit / rc.d script (DSM) | LaunchDaemon plist | `crates/mobihop-node/src/service.rs` |
| Desktop autostart | Supported | XDG autostart | LaunchAgent | `crates/mhop-desktop/src/autostart.rs` |
| WebView minimize memory trim / post-close working-set trim | Supported (WebView2 `SetIsVisible` + `ICoreWebView2_19::SetMemoryUsageTargetLevel`, heap compact + working-set trim after last window closes) | No-op (managed by system WebKit) | No-op (managed by system WebKit) | `crates/mhop-desktop/src/webview_memory.rs`, `crates/mhop-desktop/src/lib.rs` |
| Token / key file permissions | Explicit DACL via `icacls` (current user / Administrators / SYSTEM); doctor verifies token ACL | `0600` (`0640` with access group) | `0600` (`0640` with access group) | `crates/mobihop-node/src/keystore.rs`, `crates/mobihop-relay/src/keystore.rs`, `crates/mhop-rpc/src/auth.rs`, `crates/mobihop-node/src/doctor.rs` |

## Change impact map

The table summarizes [`tools/platform-impact.json`](../tools/platform-impact.json); the JSON file is what the gate reads, and the two must match.

| Changed paths | Affected platforms | Local / CI verification |
|---|---|---|
| `crates/mobihop-proto`, `crypto`, `transport`, `routing`, `dataplane`, `node`, `host`, `agent`, `mhop-rpc`, `mhop-plugin*`, `mhop-relay-contract`, `vendor/tappers` | Windows x64/ARM64, Linux x64/arm64/armv7, macOS Universal, Android arm64/x86_64 | Host `phase-gate`; `ci.yml` `platform-gate` (strict, ubuntu) + `windows-arm64-cross` (advisory) + `macos-core` (advisory); `test` job on ubuntu/windows |
| `crates/mobihop-cli`, `bundle`, `control`, `relay` | Windows x64/ARM64, Linux x64/arm64/armv7, macOS Universal | Host `phase-gate`; `ci.yml` `platform-gate` + `windows-arm64-cross` (advisory) + `macos-core` (advisory) |
| `crates/mhop-android`, `android/**` | Android arm64/x86_64 | Host `phase-gate` (host clippy + Gradle); `android` CI (arm64 + x86_64) + `platform-gate` |
| `crates/mhop-desktop` | Windows x64/ARM64, Linux x64, macOS Universal | Desktop CI (ubuntu/windows); ARM64 cross check locally when toolchain is installed; macOS desktop only in the release workflow |
| `plugins/remote-desktop`, `plugins/file-transfer`, `plugins/relay-deploy` | Windows x64, Linux x64, macOS Universal | Plugin CI (ubuntu/windows blocking; macOS advisory); fragment consistency checked by `node scripts/check-platform-matrix.mjs` |
| `tools/render-plugin-manifest.sh`, `tools/render-plugin-manifest.ps1` | Windows x64, Linux x64, macOS Universal | `ci.yml` docs job renders every plugin/platform with both scripts and diffs the output; staging scripts run on the target OS during release builds |
| `ui/**` | Platform-neutral | UI CI + embedded build |
| `edge/**` | Platform-neutral | Edge CI |
| `docs/**`, `README*.md`, `AGENTS.md` | Platform-neutral | `node scripts/check-docs.mjs` |
| `tools/build-installers.ps1`, `tools/stage-wintun.ps1`, `tools/stage-bundled-plugins.ps1`, `packaging/windows/**` | Windows x64/ARM64 | Windows release job |
| `tools/build-linux*.sh`, `tools/build-armhf-deb.sh`, `tools/build-dsm-installer.sh`, `tools/zigcc.sh`, `packaging/dsm/**`, `deploy/**` | Linux x64/arm64/armv7 | Linux release / docker jobs |
| `tools/build-macos.sh` | macOS Universal | macOS release job |
| `packaging/npm/**` | Windows x64, Linux x64/arm64/armv7, macOS Universal | npm package CI |
| `.github/workflows/**`, `tools/gate.ps1`, `tools/phase-gate.ps1`, `tools/platform-impact.json` | All tiers | Host gate script syntax + DryRun; CI workflow validation |

### How `tools/phase-gate.ps1` uses this map

- It prints an **affected platforms** section for every change set and marks which platforms the local host covers and which have no PR CI coverage.
- For affected cross-check entries it detects local toolchains:
  - Android NDK + installed Rust target: `mobihop-node` / `mhop-android` cross check.
  - Windows MSVC ARM64 tools + clang + installed Rust target: `aarch64-pc-windows-msvc` check.
  - Linux/macOS host with zig + installed Rust target: minimal CLI cross check for Linux arm64/armv7.
- Installed toolchains run automatically and their failures fail the gate. Missing toolchains on an applicable host are reported as **unverified** and do not block by default; pass `-StrictPlatforms` to make those missing prerequisites fail. Cross checks that require another host OS (for example Linux zig cross checks on a Windows host) are reported as **cross-host** and never become strict failures on the current host.
- Use `-VerifyPlatforms off` to skip cross-check execution (for example fast host-only runs). `-DryRun` prints the plan without executing anything.
- `-PlatformOnly` skips host-side checks (fmt/check/clippy/test, UI, Edge, desktop) and runs only the platform-impact analysis plus cross checks. CI job `platform-gate` (ubuntu) provisions NDK + zig + Rust cross targets and runs `phase-gate.ps1 -PlatformOnly -StrictPlatforms`, so affected Android and Linux cross checks are blocking there; `windows-arm64-cross`, `macos-core` and the macOS plugin matrix rows are advisory (`continue-on-error`) until their baselines are green.
- Platforms that cannot be verified on the current host (for example macOS on a Windows host) stay listed as "not locally verified" and must be named as such in the phase report.

## Maintenance rules

1. New or changed platform support, target triples, release artifacts or CI jobs: update the matrix and `tools/platform-impact.json` in the same change.
2. New `#[cfg(target_os / target_arch / unix / windows)]` branches or platform-specific dependencies: register the affected paths and platforms in the impact map.
3. Historical platform debt is reduced monotonically (ratchet): new changes must not widen the set of unverified platforms. New CI jobs start advisory (`continue-on-error`) and become blocking once their baseline is green; the PR CI column above must state blocking vs advisory.
4. `node scripts/check-docs.mjs` (and the standalone `node scripts/check-platform-matrix.mjs`) validates this document against `tools/platform-impact.json` (platform labels, rule references, cross-check definitions, key path coverage) and validates the built-in plugin platform manifest fragments.
5. Plugin manifests: shared fields live in `plugins/<plugin>/plugin/mhop-plugin.toml` (kept identical to the Windows package manifest for host builds and tests). Platform-specific fields live in `plugins/<plugin>/plugin/platform/{windows,linux,macos}.toml`; staging scripts render the package manifest through `tools/render-plugin-manifest.sh` or `tools/render-plugin-manifest.ps1` instead of `sed` rewrites. Changing `supported_os`, `entrypoint` or companion binary names requires updating the fragments in the same change; `node scripts/check-platform-matrix.mjs` verifies the source manifest matches `windows.toml`, each fragment's `supported_os` matches its platform, and the entrypoint stems agree across platforms.
6. Keep this document free of machine-specific details (local paths, device names, internal records); describe only platforms, architectures, toolchains and repository-relative paths.
