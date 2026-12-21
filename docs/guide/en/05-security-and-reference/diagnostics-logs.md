# Logs & diagnostics

## When to use this

A node behaves unexpectedly, links keep switching, or an agent request fails, and you want the event timeline, runtime logs, or a redacted diagnostics bundle for evidence.

## Prerequisites

- Access to the full WebUI or the local `data_dir` / log directory. Read-only viewing needs no root; changing log level or exporting may need local write permission.
- A diagnostics bundle can contain local paths, interface names, and a config summary—review before sharing.

## Event timeline (`#diagnostics-events`)

**Logs & diagnostics → Event timeline** shows handshakes, path downgrades, agent calls, webhook pushes, and other events in reverse chronological order with category filters. It answers "what happened a few minutes ago" faster than scrolling raw logs. Events are operational records, not packet captures, and contain no ciphertext payloads.

![Event timeline](../../../assets/screenshots/en/20-diagnostics-events.webp)

## Runtime logs (`#diagnostics-logs`)

**Runtime logs** shows node output filtered by level: `error` / `warn` / `info` / `debug`. Lower the level temporarily to reproduce an issue and restore it afterward to avoid disk growth. Adjust it in the page or config; `mobihop diag --json` provides a structured local diagnostic summary.

## Diagnostics bundle (`#diagnostics-bundle`)

**Export diagnostics bundle** packs a config summary, state snapshot, recent logs, and version info into a tar file and redacts sensitive fields before export (PSK, tokens, and private keys should not appear). Unpack and inspect it before sending to maintainers.

![Export diagnostics bundle](../../../assets/screenshots/en/21-diagnostics-bundle.webp)

## CLI troubleshooting

```bash
mobihop status --json
mobihop peers --json
mobihop routes --json
mobihop paths --json
mobihop diag --json
```

These read from the same data directory. Make sure `--data-dir` matches the node, or you may see an empty snapshot.

## Expected result and verification

- The event timeline shows handshake, downgrade, or failure records matching the incident time.
- The bundle unpacks cleanly, contains version/platform/state, and has no plaintext PSK, token, or private key.
- After changing the log level, new logs appear at the expected level; restoring it stops rapid disk growth.

## Troubleshooting and security notes

- **Never paste unredacted logs into public issues**: copied logs may include paths, addresses, or tokens. Prefer the diagnostics bundle and review it again.
- **Events missing / empty**: confirm you are reading the current data directory; a restart begins a new log session, and old event retention depends on local log files.
- **A bundle is not a backup**: it is for troubleshooting and does not guarantee complete identity keys or restorable config. Back up `node.toml` and `data_dir/` separately before upgrades.

---

**Previous:** [Security & ACL](security-and-acl.md) · **Back:** [Docs home](../README.md) · **Next:** [Settings & i18n](settings-and-i18n.md)