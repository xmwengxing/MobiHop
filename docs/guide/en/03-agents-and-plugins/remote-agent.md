# Remote agent

## When to use this

You want a local agent (or yourself) to run controlled workspaces on another device in the mesh—executing commands, handling files, or driving developer tools remotely—while retaining approvals and audit for each action.

## Prerequisites

- Both nodes are in the mesh and can `ping` each other; the remote node runs a complete build with the agent executor (desktop / full installer).
- The remote user has granted this device or session access and accepted the relevant approval and sandbox policies.
- Remote access is not an unconditional shell. Check workspace roots, available tools, and approval settings first.

## Steps

1. In the full WebUI sidebar, open **Remote agents → Workspaces** (`#remote-workspace`).
2. Choose an online peer and create a workspace: name, working directory, and purpose. If the peer is offline or unsupported, the page says so explicitly.
3. Send a task or command in the workspace and wait for the remote result. Actions needing approval appear in Approvals for the remote or local owner to confirm.
4. Under **Harnesses** (`#remote-harnesses`), inspect available executor/harness state and versions, update or disable one as needed.
5. Handle pending requests under **Approvals** (`#remote-approvals`); review steps and output in the record after completion.

![Remote agent workspace](../../../assets/screenshots/en/15-remote-workspace.webp)

## Expected result and verification

- The workspace list shows created sessions and peer online state.
- A read-only command (list a directory) returns remote output; a modifying command waits for approval and runs after approval.
- After disconnecting or closing the workspace, the peer rejects new requests for that session.

## Troubleshooting and security notes

- **Peer offline / unsupported**: restore the link and retry. The minimal Docker image has no agent executor; use a full node.
- **Every command waits for approval**: this is the expected guard. Check remote approval policy and owner availability; do not disable all approvals just for convenience.
- **Session isolation**: remote executors run under the remote user's permissions. Do not expose an admin account to untrusted peers, and revoke access when finished.
- See [Security & ACL](../05-security-and-reference/security-and-acl.md) for architecture and boundaries.

---

**Previous:** [Agent hub](agent-hub.md) · **Back:** [Docs home](../README.md) · **Next:** [Plugin marketplace](plugin-marketplace.md)