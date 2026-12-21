# Agent hub

## When to use this

You want local or remote AI tools to inspect MobiHop network state, diagnose links, and perform controlled actions while keeping permission boundaries and audit records.

## Prerequisites

- The **Agent Mesh** section is available in the full WebUI. Desktop and complete builds include the agent executor; the minimal Docker image does not (those APIs return a 503 gating message).
- Before real operations, review sandbox directories, approval policy, and blocked commands. Do not enable unattended execution before reviewing policy.

## Page structure

### Tool catalog (`#agents-tools`)

The Tools page lists tools available to agents with parameter summaries and risk levels, answering "what can the AI actually do?". Read-only tools can usually run directly; tools that change networking or execute commands are gated by approvals, sandbox rules, or policy.

![Agent tool catalog](../../../assets/screenshots/en/12-agents-tools.webp)

### MCP access (`#agents-mcp`)

The MCP page generates or shows MCP configuration for clients (local CLI, IDEs, or other MCP-capable tools). After copying it into a client, the agent discovers tools through one local endpoint. Before connecting:

- Keep the client and server on loopback, or use explicitly authorized transport.
- Configure approval policy for any tool with write capability.
- Never commit configs containing tokens.

![MCP configuration](../../../assets/screenshots/en/13-agents-mcp.webp)

### Tasks, approvals, and kill switch (`#agents-tasks`)

The Tasks page shows background agent task state, steps, and results. Actions requiring confirmation wait in Approvals for a human to approve or reject. The **Kill switch** aborts queued, waiting, and running tasks. Task history and audit records help with review, but are not packet captures.

![Agent tasks and approvals](../../../assets/screenshots/en/14-agents-tasks.webp)

### Policy, diagnose, and sandbox

The sidebar also exposes policy, diagnose, and sandbox pages: allowed local directories (read-only / read-write), blocked commands, tool approval policy, and an environment diagnostic. A sandbox limits what the agent can reach when running commands; it does not replace OS permission isolation.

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