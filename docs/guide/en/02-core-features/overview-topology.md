# Overview & topology

## When to use this

You want a quick health check: which devices are online, whether traffic takes a direct or relayed path, and where a particular node or link sits on the topology.

## Prerequisites

- A running MobiHop node with the full console open (or demo mode if you only want to explore the UI without a node).
- For real node data, the browser must use a valid local API token; the desktop app injects it automatically.

## What the page shows

Under **Overview** in the sidebar you get three layers:

1. **Active network card**: network name, running state, virtual IP, listen ports (for example UDP 51820 / TCP 51820), invite button, and pause-traffic control.
2. **Network topology**: nodes and links with gateway/relay badges, online state, RTT, packet loss, aggregate up/down throughput, and per-second frame paths. Filter buttons show only online / direct / relayed / gateway / agent-capable nodes.
3. **Relay & path panel**: current relay, reported rate (Mbps), outbound frame destination (direct / relay / relay-forwarded / edge room), and link quality.

![Overview: network topology and relay paths (dark)](../../../assets/screenshots/en/01-overview-topology.webp)

A light theme is available for bright rooms or projectors:

![Overview: network topology and relay paths (light)](../../../assets/screenshots/en/02-overview-topology-light.webp)

On narrow screens the sidebar collapses into a menu, and topology and metrics stack into one column:

![Overview at mobile width (390px)](../../../assets/screenshots/en/25-overview-mobile.webp)

## Device list

Switch the topology card to **Device list**, or open `#overview-list` directly. Devices are sorted with local and online nodes first and show virtual IP, next hop, RTT, loss, direct/relayed badge, and whether agent tools are available. Click a virtual IP to copy it for `ping` or `ssh`.

![Device list](../../../assets/screenshots/en/03-overview-devices.webp)

## Expected result and verification

- When connected, "online nodes" should be greater than zero. If you only see yourself, confirm both sides use the same network name and PSK.
- Once links are stable, `mobihop status` should agree with the page on known nodes, links, and sessions; add `--json` for scripts.
- The topology is auxiliary evidence only: verify reachability with bidirectional `ping` to the peer's virtual IP.

## Troubleshooting and security notes

- **Peer discovered but 100% loss**: common with symmetric NAT (NAT4) and no usable relay. Configure a self-hosted relay or WSS edge room first; see [Routing & exit](routing-and-exit.md) and [Troubleshooting](../05-security-and-reference/troubleshooting.md).
- `.local` entries or demo data appear only in Mock mode and do not represent a real network.
- **Pause traffic** stops forwarding without deleting configuration; remember to resume before assuming the node is broken.

---

**Previous:** [Quick start · CLI](../01-getting-started/quickstart-cli.md) · **Back:** [Docs home](../README.md) · **Next:** [Network management](network-management.md)