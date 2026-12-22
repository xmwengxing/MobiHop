# Security & ACL

## When to use this

You want to understand the network access boundary, simulate ACL rules, handle sensitive approvals and agent sandboxing, and review access audit records. This page focuses on safe usage.

## Prerequisites

- The full WebUI is reachable and your user can view access and policy; changing policy or handling approvals may need extra permission.
- You know which devices are trusted members. Without a control plane, everyone holding the PSK is in the same trust domain.

## Access & ACL (`#security-access`)

The page shows the access boundary and ACL rules and can simulate a request: choose subject, target, and action to see which rule matches and why it allows or denies. Simulate before changing rules to avoid blocking critical links.

![Access & ACL](../../../assets/screenshots/en/19-security-access.webp)

> Without a control plane, ACL follows local policy/config. For per-device registration, revocation, and centralized policy, deploy a [self-hosted control plane](../04-self-hosting-and-ops/self-hosted-control.md).

## Approvals (`#security-approvals`)

**Security → Approvals** lists sensitive actions waiting for human confirmation (agent tool execution, remote Host API calls, and similar). Each entry shows subject, action, target, and risk summary. Confirm origin and impact before approving; reject anything unexpected.

## Agent sandbox (`#security-sandbox`)

The sandbox limits local directories (read-only / read-write), command policy, and blocked commands for agent execution, with a sticky save bar at the bottom showing unsaved changes plus Save/Discard. Caller admission is governed by the mesh trust mode under **Access & ACL**, and built-in tool exposure lives under **Agent hub → Tool federation**. It reduces accidental damage and prompt-injection impact but **does not replace** OS account isolation: never run untrusted tasks as administrator. The same area is also reachable from [Agent hub](../03-agents-and-plugins/agent-hub.md).

## Audit (`#security-audit`)

The audit page lists subjects and access records over time for review. Records may contain paths, tool names, and task summaries—redact before sharing.

## Network security essentials

- **Invite links and PSK**: an invite is a join credential. Only rotating the network key permanently invalidates old members; "Disconnect" only blocks locally.
- **Blind relay**: forwards ciphertext only and holds no session keys, but prefer a relay you control or trust to reduce metadata exposure.
- **Plugin trust**: install and upgrade strictly verify signatures; trust writes happen only in CLI; review permissions item by item.
- **Exit node**: hands non-mesh traffic to another device; default is fail-closed, use fail-open cautiously.

## Expected result and verification

- ACL simulation gives a clear matching result for both allow and deny; post-change access matches simulation.
- Pending actions do not run before approval; rejecting stops the task.
- Audit shows the corresponding access and approval records.

## Troubleshooting and security notes

- **Simulation allows but traffic fails**: ACL is only one factor; check routing, firewall, peer online state, and exit policy.
- **Shared-PSK boundary**: PSK admits members but does not identify individuals; use a control plane and key rotation when per-device revocation is needed.
- **Do not disable every security control during an incident**: narrow the scope, preserve audit and signature checks.

---

**Previous:** [Performance tuning](../04-self-hosting-and-ops/performance-tuning.md) · **Back:** [Docs home](../README.md) · **Next:** [Logs & diagnostics](diagnostics-logs.md)