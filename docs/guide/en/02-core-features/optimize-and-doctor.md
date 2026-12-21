# Diagnostics & tuning

## When to use this

Networking works, but you want to investigate latency, loss, MTU, or NAT type, run a quick health check, and store reusable optimization profiles.

## Prerequisites

- A running node; diagnostics are only meaningful with at least one peer.
- Diagnostics and optimization can modify local network settings and require a writable local control API; some fixes need administrator / root.

## Doctor

Open **Diagnostics & tuning → Doctor** (`#optimize-doctor`) and run it. Results are grouped by category (connectivity, transport & firewall, DNS, routing, node configuration, and more) with severity and available fixes. Review each fix before applying it individually.

![Doctor](../../../assets/screenshots/en/06-optimize-doctor.webp)

Use it to answer why a link always relays, whether a firewall blocks the listen address, whether MTU needs adjustment, or whether configuration conflicts exist. When unsure, export a diagnostics bundle first instead of applying every fix.

## Optimization profiles

**Optimization profiles** (`#optimize-profiles`) store reusable parameter sets such as "low-latency LAN" or "relay-first across ISPs":

- Each profile groups comparable settings (dual-stack listen, port mapping, MTU, STUN, path hysteresis, and switch cooldown).
- Applying a profile shows a diff against the current configuration; restart the node or wait for hot reload as indicated.
- Review apply history on the same page and restore defaults if needed.

![Optimization profiles](../../../assets/screenshots/en/07-optimize-profiles.webp)

## STUN and NAT type

**STUN** (`#optimize-stun`) shows the NAT type detected in the background and probe details:

| Value | Meaning | Hole-punching outlook |
|---|---|---|
| `Public` | The host has a public address | Direct connectivity |
| `NAT1(FullCone)` / `NAT2(Restricted)` | Cone NAT | Likely direct |
| `NAT3(PortRestricted)` | Port-restricted cone | Often direct; symmetric peers fall back to relay |
| `NAT4(Symmetric)` | Symmetric NAT | Cannot hole-punch against another symmetric NAT; relay required |
| `Unknown` | Not enough servers or timeout | Does not block networking; simply inconclusive |

![STUN and NAT type](../../../assets/screenshots/en/08-optimize-stun.webp)

The default server list can be omitted; setting `stun_servers = []` disables active probing. Probing never blocks networking and only explains path selection.

## Expected result and verification

- The report shows no "critical" findings, or each one has a clear cause and action.
- After applying an optimization profile, `mobihop status` and topology RTT/loss/path match expectations.
- NAT1/NAT2 usually connect directly; with NAT4 or Unknown, configure a usable relay.

## Troubleshooting and security notes

- **Do not treat the report as network-wide truth**: it reflects the local node; check relays and peer firewalls as well.
- Record the original MTU and port-mapping values before changing them; wrong values can slow or break all traffic.
- Automatic fixes still require permission confirmation; before fixing a remote machine, ensure you will not cut off your own access.

---

**Previous:** [Routing & exit](routing-and-exit.md) · **Back:** [Docs home](../README.md) · **Next:** [Wake-on-LAN](wake-on-lan.md)