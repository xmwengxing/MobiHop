# Compatibility

## When to use this

You need to confirm whether a platform supports a capability, or you are migrating from another tool / older version and want the corresponding entry and known boundaries. The **Compatibility** page in the console lists common capabilities item by item.

## View compatibility items (`#compat`)

Open **Compatibility** in the full WebUI sidebar to see each capability's state, notes, and entry point grouped by category—transport and firewall, exit node / default route, DNS, WebDAV alternatives, and more. States reflect the actual implementation: unsupported items say so explicitly instead of showing a fake toggle.

![Compatibility](../../../assets/screenshots/en/24-compat.webp)

## Platform support overview

| Capability | Windows | Linux | macOS | Container / NAS |
|---|---|---|---|---|
| Core networking / TUN | Supported (needs `wintun.dll`) | Supported (`iproute2`, `/dev/net/tun`) | Supported | Supported (host network + `NET_ADMIN` + tun) |
| Tray / Quick Panel | Supported | Depends on desktop environment | Supported | Not included (CLI-only image) |
| Bundled plugins (File Transfer / Relay Deploy / Remote Desktop) | Supported | Supported (Remote Desktop depends on platform capabilities) | Supported (Remote Desktop may be limited) | Not included |
| Agent executor / Remote agent | Supported | Supported | Supported | Not included (API returns 503 gating message) |
| Direct exit node | Supported | Supported | Supported | Needs host forwarding and privileges |
| Proxy exit node | Not supported (Linux-only) | Supported (needs proxy) | Not supported (Linux-only) | Requires a Linux host and proxy |
| WSS edge room | Supported | Supported | Supported | Supported |

> This is an overview. Check the console page and current release notes for exact switches, rollout, and limits. The container image received full networking validation on amd64; arm64/armv7 focused on build and startup, so verify on your actual NAS model. For per-platform / architecture support tiers, build artifacts and known capability degradations (such as kernel NAT, user-nat and GSO/GRO differences), see the [Platform support matrix](../../../PLATFORM_MATRIX.md).

## Not offered

- **Not a full-tunnel VPN**: it does not replace the default route; use an exit node explicitly, default fail-closed.
- **No global protocol switch or QUIC**: transports are UDP and WSS; there is no global protocol toggle here.
- **The minimal Docker image excludes plugins and agents**: use the full installer for those.
- **Blind relays do not support WSS ingress**: use a token relay with your own certificates if you need WSS ingress.

## Migration notes

- The old `remote-agent` plugin has been merged into the core (Plugin center no longer lists `remote-agent`); use Remote agents or Agent Mesh.
- The legacy `mobihop multi -c a.toml -c b.toml` entry still works as static startup without manifest state or WebUI aggregation; new deployments should use `--manifest`.
- Old invite links have no session identifier and perform overwrite-style joining; use new invites for temporary sessions and disconnect support.

## Expected result and verification

- Capabilities relevant to your use case show as supported and their entries open the right page.
- Unsupported platform items (plugins/agents in the container) give an explicit message instead of failing silently.
- After migration, `mobihop status --json` agrees with the page.

## Troubleshooting and security notes

- **No plugins in the container**: that is the minimal image boundary, not an install failure; use the full installer.
- **No Remote Desktop on macOS/Linux**: related to platform session capabilities and permissions; Linux supports X11 only (Wayland-only sessions are unsupported), macOS requires Screen Recording and Accessibility permissions, and hardware encoding and system-session capabilities are Windows-only. Check Compatibility and plugin permissions first.
- For details, rely on this table and the feature guides.

---

**Previous:** [Configuration reference](config-reference.md) · **Back:** [Docs home](../README.md) · **Next:** [Troubleshooting](troubleshooting.md)