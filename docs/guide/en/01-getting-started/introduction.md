# Introduction

## When to use this

You want to connect a NAS at home, a desktop at the office, a cloud server, and a laptop into one private virtual LAN without routing all internet traffic through a VPN or relying on a hosted account. MobiHop puts these machines on a virtual network over end-to-end encrypted peer links and only manages its own `mobihop0` interface.

## Key capabilities

- **Virtual LAN**: every device gets a virtual IPv4 address (default `10.77.0.x/24`) and can reach peers by IP.
- **End-to-end encryption**: sessions use Noise IKpsk2 with ChaCha20-Poly1305; relays forward ciphertext and never hold session keys.
- **Direct first**: peers punch holes or connect on the local network when possible, then fall back to UDP relays or WSS edge rooms with probing, hysteresis, and cooldown.
- **Zero-knowledge blind relays**: public or self-hosted blind relays do not need the network PSK or a seed trust anchor.
- **Optional extensions**: official plugins add file transfer, relay deployment, and remote desktop; agent collaboration adds MCP and remote workspaces guarded by sandboxing, approvals, and a kill switch.
- **Bilingual console**: the full WebUI, desktop Quick Panel, and CLI support Simplified Chinese and English with dark and light themes.

## How it works (concepts)

Each device runs a node daemon. Its configuration declares the network name, shared PSK, and reachability points (seeds or relays). Nodes discover each other through gossip, establish end-to-end sessions, and use the route table to send virtual IP or subnet traffic into the tunnel. A control plane is optional: without one, peers join with the shared PSK; with a self-hosted control plane, devices can be registered, revoked, and assigned ACLs.

> Related: [Installation](installation.md) · [Quick start · GUI](quickstart-gui.md) · [Security & ACL](../05-security-and-reference/security-and-acl.md) · [Self-hosted blind relay](../04-self-hosting-and-ops/self-hosted-relay.md)

![MobiHop console overview and network topology (dark theme)](../../../assets/screenshots/en/01-overview-topology.webp)

## What MobiHop is not

MobiHop is **not** a full-tunnel VPN. It does not replace the default route; it forwards traffic only on `mobihop0` and explicitly configured subnet routes or exit-node policies. To send non-mesh traffic through a remote exit, enable an exit node under Routing & exit and understand its fail-closed behavior.

## Expected result

After this getting-started section you can install and start a node, create or join a network, verify bidirectional `ping` from either the GUI or CLI, and know which guide to read next.

---

**Previous:** [Docs home](../README.md) · **Back:** [Docs home](../README.md) · **Next:** [Installation](installation.md)