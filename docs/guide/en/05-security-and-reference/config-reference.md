# Configuration reference

## When to use this

You are writing or reviewing `node.toml` and need the meaning, defaults, and apply timing of key fields—without confusing WSS edge rooms, UDP relays, seeds, and exit policy.

## Prerequisites

- Identity keys exist in the data directory (`mobihop keygen` or first join); `data_dir` must match startup.
- Back up the file before editing. Fields affecting listen, TUN, exit capability, or failure policy usually require a node restart.

## Minimal configuration example

```toml
network_name   = "my-net"
psk            = "<NETWORK_PSK>"
listen         = "0.0.0.0:52018"
virtual_ipv4   = "10.77.0.1/24"
interface_name = "mobihop0"
data_dir       = "~/.mobihop"
local_api_listen = "127.0.0.1:19900"

[[seeds]]
addr            = "203.0.113.20:52018"
node_id         = "<SEED_NODE_ID>"
identity_pubkey = "<SEED_IDENTITY_PUBKEY_HEX>"
```

> Never commit real PSKs, private keys, or tokens. Placeholders above are not production values.

## Field quick reference

### Basics and identity

| Field | Meaning |
|---|---|
| `network_name` | Network identifier; identical on every member |
| `psk` | Shared network secret used for membership admission and key derivation; included in invite links |
| `virtual_ipv4` | Local virtual IPv4 and subnet, for example `10.77.0.1/24`; unique within the network |
| `interface_name` | TUN interface name, default `mobihop0` |
| `data_dir` | Directory for identity, state, tokens, and logs |
| `listen` | Data-plane listen address, default `0.0.0.0:52018`; a specific IP restricts the interface |

### Local console

| Field | Meaning |
|---|---|
| `local_api_listen` | Local control API / WebUI listen address; desktop defaults to `127.0.0.1:19900`, container template uses `0.0.0.0:19900` |
| `local_api_token` / token in data directory | Control API uses a Bearer token; never expose it to untrusted networks |

### Reachability: seeds, relays, edge

| Field | Meaning |
|---|---|
| `[[seeds]]` | Trusted direct peer: `addr`, `node_id`, `identity_pubkey`, plus optional `ws` / `ws_only` / `ws_fingerprint` |
| `[[relays]]` | UDP/TCP relay entry (strict field set; per-entry `token` is **not** accepted): `addr`, `node_id` (may be empty for blind TOFU discovery), optional `priority`, `blind` (zero-knowledge blind relay), optional `tcp` (TCP transport enabled) |
| `relay_token` | **Top-level write-only** relay admission token (used by non-blind relays, never inside `[[relays]]`): never echoed by API or snapshots (snapshots return only `relayTokenConfigured`); passing `null`/omitting on unrelated updates preserves the stored value; changing it requires a node restart (`requiresRestart` lists `relayToken`) |
| `[edge]` | Self-hosted Cloudflare WSS edge room: `mode` (`"custom"` only), `url` (domain/port only, no `/mesh/` path), `connect_ip_mode` (`"auto_dns"` or `"custom"`), `connect_ip` (accepted and returned only when `connect_ip_mode = "custom"`). The retired hosted official line (`"official"`) and official preferred-IP mode (`"official_auto"`) are rejected with an explicit error at TOML deserialization and validation time |
| `bootstrap-pins.json` (data directory) | Pinned NodeId after automatic discovery for domain endpoints; a changed identity refuses automatic switching |

> Cloud monitor tokens (`monitoring_token`) are write-only too: passing `monitoringToken: null` (or omitting it) in an API update keeps the stored token. Applying an endpoint or undoing the last endpoint change in the Relay Deploy plugin follows this same preservation rule.

### Transport and path selection

| Field | Meaning |
|---|---|
| `mtu` | Virtual interface MTU, default 1380; larger is not always better |
| `listen_dual` | Dual-stack IPv4/IPv6 listen when binding an unspecified address, default `true` |
| `stun_servers` | Public STUN probe servers; set `[]` to disable active probing |
| `stun_probe_timeout_ms` | STUN probe timeout, default 1500 (100..=30000) |
| `port_mapping` | `off` (default) / `auto` / `upnp` / `natpmp` / `pcp`; IPv4 only |
| `port_mapping_gateway` / `port_mapping_lease_secs` | NAT-PMP/PCP gateway and lease |
| `public_addr` | Manually declared public address (public unicast only; address family must match the listen socket) |

### Control plane and isolation

| Field | Meaning |
|---|---|
| `control_endpoint` | Self-hosted control-plane URL; omit to rely on shared-PSK networking |
| `control_heartbeat_ms` | Heartbeat interval, must be <= 10s so revocation takes effect within 30s |
| Exit capability / quotas / fail policy | Configured in WebUI Routing & exit; some fields apply after restart |

## Apply timing and verification

- Restart the node after changing `listen`, `virtual_ipv4`, `interface_name`, `mtu`, or exit capability / fail policy.
- Changes to `[[seeds]]` / `[[relays]]` / `[edge]` rebuild declared links on reload or restart.
- `local_api_listen` applies after restart; update URL and token accordingly.

```bash
mobihop config-ensure --config node.toml
mobihop status --json
```

## Troubleshooting and security notes

- **Wrong section**: WSS edge rooms go in `[edge]`, UDP self-hosted relays in `[[relays]]`, seeds in `[[seeds]]`.
- **Private / CGNAT `public_addr`**: startup validation rejects it because it is unreachable from outside.
- **Configuration leaks**: strip `psk`, `token`, identity private keys, and `local_api_token` from backups and issues; prefer `mobihop keygen` and restrictive file permissions.

---

**Previous:** [CLI reference](cli-reference.md) · **Back:** [Docs home](../README.md) · **Next:** [Compatibility](compatibility.md)
