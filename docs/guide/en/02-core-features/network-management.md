# Network management

## When to use this

You need to create or switch network profiles, invite a new device, review temporary-help sessions, rotate the network key, or run multiple independent networks on one machine.

## Prerequisites

- The full WebUI is open; creating or editing profiles requires a writable local control API (desktop app or local token).
- The experimental multi-network feature requires administrator / root and a separate data directory, TUN interface, listen port, and virtual subnet for each instance.

## Network profiles

Open **Network management → Network profiles** (`#network-profiles`) to see saved profiles. Each card shows the network name, virtual address, peer count, listen settings, and state; you can create, edit, duplicate, or delete profiles.

![Network profiles](../../../assets/screenshots/en/04-network-profiles.webp)

Profile editing covers:

- **Seeds**: trusted direct peers (address + node ID) for LAN or publicly reachable devices.
- **Self-hosted relays (UDP/TCP blind relays)**: just an `IP:port`, with zero-knowledge blind or token mode. Non-blind admission tokens use the top-level write-only `relay_token` (never echoed in UI; changing it requires a restart).
- **WSS edge rooms**: self-hosted (`custom`) Cloudflare blind relay domain addresses, with optional fixed connect IP in `autoDns` / `custom` modes. The former hosted official default (signaling-only) line and official preferred-IP mode have been removed; legacy `official` / `officialAuto` values in configs or profiles and legacy official-only invite links are rejected with an explicit error. For Cloudflare plan-confirmed deployment, one-click apply, and undo, see the [Relay Deploy plugin](../03-agents-and-plugins/plugin-relay-deploy.md) (it also enforces target domain/port matching for preferred IPs applied to custom edge).
- **Advanced parameters & monitoring**: path switching policy and cloud monitor reporting.

## Invites and temporary sessions

**Invites & temporary sessions** (`#network-invites`) creates and manages invites for the current network:

1. Click **Generate invite**, set a lifetime in hours (leave blank for no expiry), and generate a link or QR code.
2. A new device opens the link or pastes it into **Join network**. Session-aware invites create a temporary profile that can later be ended to restore the previous network.
3. Review invite ownership, state, and expiry; use **Disconnect this device** to reject that device's frames locally.
4. To end temporary help, the guest clicks **End temporary session**. To invalidate an old member permanently, the owner uses **Rotate network key**.

![Invites and temporary sessions](../../../assets/screenshots/en/05-network-invites.webp)

> **Important**: an invite link contains the network PSK and is a join credential. Disconnecting only blocks the device locally and is not cryptographic revocation. After rotating the key, every device must rejoin with a new invite.

## Rotate the network key

Use **Rotate network key** on the profile or invite page. The node generates new network credentials and invalidates old invites. Old links stop working immediately; distribute new invites to every member and update the PSK in automation.

## Multi-network instances (experimental)

To connect one machine to two unrelated networks (for example home and office), use a manifest (`multi-instance.toml`):

```bash
sudo mobihop multi --manifest ./multi-instance.toml
mobihop multi --manifest ./multi-instance.toml --status --json
```

Each instance needs its own `data_dir`, TUN interface, listen port, virtual subnet, and local API port, and at least two instances must be enabled. The WebUI page **Network management → Multi-network instances** shows the supervisor and per-instance state and supports hot add/remove with confirmation. This is a productization entry point, not multi-tenant isolation.

## Expected result and verification

- After saving a profile, the node reconnects and `mobihop status` shows the new network name and address.
- An invited device appears in the topology and `mobihop peers` after joining with the new link.
- After key rotation, old invite links fail and old members cannot decrypt new sessions until they rejoin.

## Troubleshooting and security notes

- Do not overwrite one `node.toml` from multiple profiles; give each network its own config/data directory or use the multi-instance manifest.
- Virtual IPs must share a subnet and stay unique; change the default `10.77.0.0/24` if it conflicts.
- Deleting a profile does not remove peer records or revoke invites already issued; rotate the key first.

---

**Previous:** [Overview & topology](overview-topology.md) · **Back:** [Docs home](../README.md) · **Next:** [Routing & exit](routing-and-exit.md)
