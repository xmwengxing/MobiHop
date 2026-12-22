# Agent hub

## When to use this

You want local or remote AI tools to inspect MobiHop network state, diagnose links, and perform controlled actions while keeping permission boundaries and audit records.

## Prerequisites

- The **Agent Mesh** section is available in the full WebUI. Desktop and complete builds include the agent executor; the minimal Docker image does not (those APIs return a 503 gating message).
- Before real operations, review sandbox directories, approval policy, and blocked commands. Do not enable unattended execution before reviewing policy.

## Page structure

### Tool federation & local exposure (`#agents-tools`)

The **Tool federation** page is organized as a live three-step guide: confirm real sharing/exposure state, confirm the real number of connected AI clients, then see callable remote devices.

- **Local tool exposure**: explicitly advertise the four built-in tools (`fs_read`, `fs_search`, `fs_write`, `shell_exec`) and inspect currently advertised plugin tools with risk levels (Read / Write / Execute). This switch moved here from the sandbox page.
- **Peer tool cards**: devices are keyed by unique `nodeId`; each tool card has a **Test call** action that jumps to `#agents-tasks` with the device and tool preselected. Raw token request buttons and plaintext token banners are removed.
- Whether a caller is allowed is governed by the trust mode under **Security → Access & ACL** together with the local sandbox.

![Agent tool catalog](../../../assets/screenshots/en/12-agents-tools.webp)

### Connect AI clients (`#agents-mcp`)

This is the single global MCP injection entry. Entering the tab automatically scans the eight mainstream local AI clients—no manual scan click needed.

- Supports the full lifecycle: **Generate & inject** (creates a minimal valid config when absent), **Update existing config**, and **Remove injection**.
- Writes the absolute path of the `mobihop` executable instead of a bare command name that may fail in GUI/IDE environments.
- Every write or removal creates a backup first; removal deletes only the `mobihop` entry and leaves other MCP servers intact.
- Connected MCP clients and recent call counts load automatically below and refresh periodically.

![MCP configuration](../../../assets/screenshots/en/13-agents-mcp.webp)

### Remote calls, outbound protection & kill switch (`#agents-tasks`)

- After choosing a device and tool, arguments render as a structured form generated from the tool JSON Schema (required markers, types and limits), with a one-click switch to **Advanced JSON mode**. Timeout is validated as an integer number of milliseconds ≥ 1000.
- Task states refresh in real time via WebSocket events (queued → awaiting peer approval → running → done/failed), and the task list renders once.
- **Outbound protection** in the top-right opens a unified drawer for concurrency, timeout, retries, rate limit, daily budget, and allow/deny tool lists. It covers both local WebUI tasks and all cross-node calls from the MCP bridge. Legacy `#agents-policy` bookmarks redirect here and open the drawer automatically.
- The **Emergency stop** aborts queued/pending/running scheduled tasks and active remote MCP calls, reporting actual counts; afterwards you may optionally terminate active terminal/WebUI sessions.

![Agent tasks and approvals](../../../assets/screenshots/en/14-agents-tasks.webp)

### Health & trace (`#agents-diagnose`)

Entering the tab automatically loads the health report. Stats include a by-tool view and a `byCaller` aggregation with responsive horizontal scrolling. The call timeline supports `#agents-diagnose&callId=...&remote=...` deep links and automatically queries the cross-node chain once.

### Sandbox and approval center

## Expected result and verification

- The catalog lists expected tools, and an MCP client shows the corresponding tool list after configuration.
- A read-only task succeeds; a modifying task is intercepted by approval and runs only after approval.
- After clicking the kill switch, pending or running tasks become cancelled.

## Troubleshooting and security notes

- **Least privilege**: start with read-only capabilities and open write or command execution only after verifying behavior.
- **Approvals matter**: review the command, target paths, and network impact before approving; reject unknown tasks.
- **Tokens and privacy**: MCP configs and local API tokens grant control. Audit logs may contain paths and task text—redact before sharing.

---

**Previous:** [Wake-on-LAN](../02-core-features/wake-on-lan.md) · **Back:** [Docs home](../README.md) · **Next:** [Remote agent](remote-agent.md)