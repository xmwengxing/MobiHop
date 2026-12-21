# Troubleshooting

## When to use this

Networking fails, paths keep falling back to relays, the browser cannot reach the control API, or plugins will not install or open. Start from the most common root causes below.

## First three checks

1. Both nodes are online and share the same `network_name` and `psk`.
2. `ping` the peer's virtual IP from both sides; compare `mobihop status --json` and `mobihop peers --json` for known nodes, links, sessions, RTT, and loss.
3. Check **Logs & diagnostics → Event timeline** and a diagnostics bundle around the incident time. Never post unredacted tokens or PSKs publicly.

## Common symptoms

| Symptom | Likely cause | Action |
|---|---|---|
| **Peer discovered but 100% loss** | Symmetric NAT (NAT4) without a usable relay, or firewall blocking UDP | Configure a self-hosted relay / WSS edge room; check cloud security group and host firewall; confirm NAT type under Diagnostics |
| **Peer never appears** | Mismatched PSK / network name, no common reachability point, invite not completed | Verify config; confirm seed/relay reachability; generate a fresh invite and `join` |
| **Always relayed** | Hole punching failed, NAT4, overly sensitive transport thresholds | Check NAT and port mapping; tune transport policy; read `mobihop paths` |
| **Subnet route unreachable** | Gateway forwarding off, firewall blocking, next-hop node offline | Enable `net.ipv4.ip_forward`, allow forwarding, verify route and next hop |
| **Browser cannot reach local API** | Node not running, wrong host/port, expired token, container using 127.0.0.1 | Confirm `local_api_listen`; check tray; use host IP in containers; reread `data_dir/mhop-rpc.token` |
| **Page shows demo data** | Mock enabled (`mhop.mock=1`) or backend unreachable fallback | Clear `mhop.mock` and reload; confirm node/backend version and process |
| **TUN creation fails** | Not admin/root, missing `/dev/net/tun` or `wintun.dll` | Run elevated; install dependencies; rerun installer or `fetch-wintun` on Windows |
| **Service fails to start** | Config syntax, data-directory permissions, port in use | `mobihop config-ensure`, `mobihop service status`, check service and event logs |
| **Plugin install rejected (unsigned / UntrustedKey)** | Publisher key not trusted, or package tampered / revoked | Trust the right public key with `mobihop plugin trust add <pub>`; verify hash; never bypass signatures |
| **Plugin UI will not open** | Plugin disabled, returned to disabled after upgrade, expired capability | Review permissions and enable under Installed; reload; check signature state |
| **Plugin center says store unavailable** | Backend has no PluginStore (minimal container image / Mock) | Use the full build or confirm `mhopd` is running |
| **Upgrade failed** | Manifest signature wrong, artifact mismatch, health check failed | `update verify` signature/artifact; inspect history; `update rollback` if needed |
| **Wake-on-LAN does nothing** | Helper outside broadcast domain, BIOS/NIC setting off, Fast Startup | Check each item in [Wake-on-LAN](../02-core-features/wake-on-lan.md) |

## Useful diagnostic commands

```bash
mobihop status --json
mobihop peers --json
mobihop routes --json
mobihop paths --json
mobihop diag --json
mobihop plugin list --json
```

## Dig deeper

- **Throughput drop / sporadic loss**: check `UdpRcvbufErrors` and raise UDP receive buffers per [Performance tuning](../04-self-hosting-and-ops/performance-tuning.md).
- **Control plane issues**: check TLS, heartbeat interval, and clock sync; see [Self-hosted control plane](../04-self-hosting-and-ops/self-hosted-control.md).
- **Exit / ACL**: simulate ACL on the Security page; check exit online state and fail-closed behavior.
- If unresolved, export a redacted diagnostics bundle and note time, platform, version, and reproduction steps.

## Expected result and verification

- After applying the matching fix, the symptom disappears and `status` / `peers` plus bidirectional `ping` recover.
- If escalation is needed, the bundle contains no plaintext credentials and includes version and timeline for diagnosis.

## Troubleshooting and security notes

- **Do not disable security controls wholesale in production**: narrow the change to the failing component and keep audit enabled.
- **Never post full invite links, tokens, or private keys**; replace placeholders like `<...>` with your own values instead of copying docs text verbatim.
- Platform-specific install and packaging issues: [Docker & NAS](../04-self-hosting-and-ops/docker-and-nas.md).

---

**Previous:** [Compatibility](compatibility.md) · **Back:** [Docs home](../README.md) · **Next:** [FAQ](faq.md)