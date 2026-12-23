# Security & ACL

## When to use this

You want to understand the network access boundary, configure local or control-plane access rules, handle sensitive approvals and agent sandboxing, and review tamper-evident audit records. This page focuses on safe usage.

## Prerequisites

- The full WebUI is reachable and your user can view access and policy; changing policy or handling approvals may need extra permission.
- You know which devices are trusted members. All cross-node agent access builds on encrypted mesh identity and your node's **Mesh Trust Mode**.

## Access & ACL (`#security-access`)

The access tab brings trust, device admission, and network access rules together:

1. **Mesh Trust Mode** (hot-applied, no restart):
   - **Personal Mesh Trust** (default for fresh installs): encrypted, non-revoked mesh devices can directly use Harnesses explicitly marked as shared and read-only sandboxed tools; writes and command execution remain governed by sandbox directory and command policy.
   - **Team Governed**: trusted devices pass read-only discovery; sessions and write operations need a first approval that can grant a time-bounded lease (trusted devices can be checked by node). On upgrade, existing non-empty `agent_allowed_callers` or `agent-policy.json` migrates to this mode so strict boundaries are never silently relaxed.
   - **Strict Zero Trust**: only explicitly listed devices may connect; sessions and high-risk actions require per-call approval and persistent leases are not honored.
2. **Device admission & cryptographic revocation**: approve pending join requests, switch the admission policy, and pick a device to revoke from the device list. Cryptographic revocation is permanent (re-invite required); this node immediately blocks the peer and drops its route and encrypted session.
3. **Data-plane ACL & simulation**:
   - Without a control plane, build rules by device, protocol, and port in the visual rule editor; rules are signed with this node's identity key, applied immediately, and persisted. Local ACLs apply only to **inbound** traffic on this node and do not support the `srcTags` dimension.
   - With a self-hosted control plane, local ACL editing becomes read-only display of control-plane policy, while the local `AclCeiling` (local authorization ceiling) still constrains all received ACLs.
   - The simulator uses the same rule matching and endorsed tags as the dataplane; non-first IPv4/IPv6 fragments are conservatively denied because ports are unknown. `src_tags` rules only trust tags endorsed in a signed control-plane ACL, never self-signed descriptors.

> Layer boundary: L3/L4 ACL rules and port filters apply to regular IP (`0x04`) packets. Agent RPC (`0x07`) is governed by encrypted session identity, unified admission/revocation, **node-level portless Deny rules**, the trust mode, authorization policy, and sandbox rules—it is not meant to be filtered by individual TCP/UDP port rules.

![Access & ACL](../../../assets/screenshots/en/19-security-access.webp)

## Approvals & policy (`#security-approvals`)

Security approvals are consolidated into one place (the remote workspace and agent hub no longer mount duplicate approval queues, and the caller side no longer runs a second approval queue):

- **Approve in place**: the top-bar bell badge and corner card combine cross-node operation approvals and manual device join approvals. Cross-node requests can be approved once, approved with a time-bounded lease (for example 15 or 30 minutes), or denied. Manual device admission is handled only in the full WebUI.
- **Suspend, resume, and auto-continue**: requests that need human approval wait asynchronously on the target (up to a bounded timeout). If approved within that window, **the original request continues and returns its result automatically**—no manual retry needed. Approving with a lease lets similar calls match the lease without prompting again. Unanswered requests remain persisted in the pending queue after timeout.
- **Authorization policy**: rules support priority editing and stable identifiers and hot-reload on save. The policy simulator supports both tool (`tool`) and remote Host (`host`) targets and shares decision logic with the runtime. Explicit Deny rules always take precedence over granted leases.

## Agent sandbox (`#security-sandbox`)

Sandbox policy is maintained only in the Security section (Agent hub keeps only the tool-exposure switch, not a second sandbox editor). Configure allowed directories (read-only / read-write), command policy, and denied commands, with a sticky save bar at the bottom showing unsaved changes plus Save/Discard and inline errors.

Read-only mode allows only system/metadata commands by default. File readers and executors that can touch arbitrary argument paths or spawn external programs (`cat`, `grep`, `find`, `fd`, `git`, etc.) are not in the default read-only allow list; use `fs_read` / `fs_search`, which are bounded by the directory sandbox, to read files. Sandboxing reduces accidents and prompt-injection impact but **does not replace** OS account isolation: never run untrusted tasks as administrator.

## Audit (`#security-audit`)

The audit tab provides **one unified audit table** plus integrity tools:

- Columns cover time, subject, category, action and summary, duration, outcome (`done`/`allowed`/`denied`/`error`/`forwarded`/`pending-approval`), and reason. Entries with a `callId` offer a one-click trace link to Agent hub → Health & Trace that loads the cross-node timeline automatically.
- Top actions verify hash-chain integrity and export a signed audit bundle. Export produces **two files**: the **audit log (`.jsonl`)** and the **signed manifest (`.json`)**. For offline verification, pair those two original files—do not edit a single byte or newline in the `.jsonl`, and do not repackage them into a new wrapper JSON and verify against the original manifest (the signature covers the raw log bytes).

## Network security essentials

- **Invite links and PSK**: an invite is a join credential. Network-wide revocation must be signed by the issuer key and propagates cryptographically (member nodes persist the join issuer public key as their trust anchor). "Disconnect" only blocks locally.
- **Blind relay**: forwards ciphertext only and holds no session keys, but prefer a relay you control or trust to reduce metadata exposure.
- **Plugin trust**: install and upgrade strictly verify signatures; trust writes happen only in CLI; review permissions item by item.
- **Exit node**: hands non-mesh traffic to another device; default is fail-closed, use fail-open cautiously.

## Expected result and verification

- ACL simulation gives matching decisions consistent with the engine, including endorsed-tag semantics.
- Actions that need approval never run before approval; if approved during the wait window they continue automatically; denied requests never execute.

## Troubleshooting and security notes

- **Simulation allows but traffic fails**: ACL is only one factor; also check mesh trust mode, peer sharing scope, routing, firewall, and exit policy.
- **Shared-PSK boundary**: PSK provides encrypted mesh membership. Personal multi-device setups can use Personal Mesh Trust with explicit sharing; teams or untrusted guests should switch to Team Governed or Strict Zero Trust.
- **Do not disable every security control during an incident**: narrow the scope, preserve audit and signature checks.

---

**Previous:** [Performance tuning](../04-self-hosting-and-ops/performance-tuning.md) · **Back:** [Docs home](../README.md) · **Next:** [Logs & diagnostics](diagnostics-logs.md)
