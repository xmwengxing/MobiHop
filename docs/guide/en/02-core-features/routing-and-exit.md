# Routing & exit

## When to use this

Your virtual subnet already works and you now want to expose a physical LAN behind a gateway, route other members' non-mesh traffic through an exit node, or tune transport switching thresholds.

## Prerequisites

- At least two online nodes with an established session.
- A subnet gateway needs the corresponding interface and forwarding privileges; enabling exit capability requires understanding the risks and extra permissions (proxy exit is currently Linux-only and needs a proxy process).
- Changing local exit capability, fail policy, or quotas may require a node restart; selecting a remote exit and granting access normally take effect immediately.

## Route table

**Routing & subnets → Route table** (`#routing-table`) lists virtual IP and subnet routes. Add a CIDR such as `192.168.50.0/24`, choose the next-hop node, and save. Deletion asks for confirmation.

![Route table](../../../assets/screenshots/en/09-routing-table.webp)

The gateway must also allow IP forwarding and pass traffic through its firewall, otherwise the route exists but is unreachable. After configuring, `ping` a host in the target subnet from a remote node and confirm the entry appears in `mobihop routes`.

## Exit node

**Routing & subnets → Exit node** (`#routing-exit`) steers non-mesh traffic through a remote exit:

1. **Remote exit**: choose an online device with exit capability; saving applies immediately. The card shows its capability, gateway/direct/relay badges, and online state. If the exit goes offline, the default is fail-closed—it will not silently leak via direct internet.
2. **Local exit capability**: off / direct / proxy. Direct uses kernel NAT to forward authorized peers' non-mesh traffic; proxy exits through a local proxy (Linux only) and follows the fail-mode when the proxy is unavailable. Changing this requires a restart.
3. **Advanced policy**: whether to fail open to direct on exit failure (exposes your real IP—use with care), proxy listen address, and default byte / concurrent flow quotas.
4. **Per-device grants**: choose an online peer and set byte quota, flow quota, and TTL. Grants are in-memory and must be reissued after a restart.

![Exit node and grants](../../../assets/screenshots/en/10-routing-exit.webp)

> **Security note**: an exit node forwards part of your network traffic through another device. Grant only trusted devices, prefer proxy exit with fail-closed; proxy exit is currently Linux-only, and Windows / macOS configurations are rejected explicitly.

## Transport policy

**Routing & subnets → Transport policy** (`#routing-transport`) shows UDP and WSS configuration status and exposes downgrade/fallback thresholds. MobiHop probes before switching: it stays direct while quality is acceptable, downgrades to relay past the threshold, and returns with hysteresis and cooldown. There is no global protocol switch or QUIC toggle.

![Transport policy](../../../assets/screenshots/en/11-routing-transport.webp)

Inspect switching history with:

```bash
mobihop paths
mobihop routes --json
```

## Expected result and verification

- After adding a subnet route, `mobihop routes` lists the CIDR and a remote host can reach the subnet.
- After selecting a remote exit, `mobihop status` shows the active exit; when it goes offline, traffic follows fail-closed or fail-open as configured.
- After tuning transport policy, `mobihop paths` explains direct/relay switches and topology matches expectations.

## Troubleshooting and security notes

- **Subnet route unreachable**: check gateway forwarding, host firewall, and whether the next-hop node is online. A working relay does not prove direct reachability.
- **Old exit still shown after switching**: confirm the save completed and refresh state; capability and fail-policy changes need a restart.
- **Use fail-open carefully**: it falls back to direct internet when the exit is unavailable and can expose your real egress IP.

---

**Previous:** [Network management](network-management.md) · **Back:** [Docs home](../README.md) · **Next:** [Diagnostics & tuning](optimize-and-doctor.md)