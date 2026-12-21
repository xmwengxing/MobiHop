# CLI reference

## When to use this

You need a quick lookup for command purposes, common options, and machine-readable output, or you are calling `mobihop` from scripts. This page is a concise reference; run `mobihop <command> --help` for the complete option list.

## Global conventions

- The plugin data directory option lives under the `plugin` subcommand (`mobihop plugin --data-dir <dir> ...`). Core node commands accept `--data-dir` where relevant (`keygen`, `status`, `service`, and others).
- Many read-only commands accept `--json` for structured output. Interactive commands often provide `--yes` to skip confirmation—use it only when you understand the effect.
- Starting a node (`up`) usually needs administrator / root to create the `mobihop0` TUN interface.
- Commands containing passwords, PSKs, or tokens redact output by default. Never paste full invite links or tokens into logs.

## Core command table

| Command | Purpose |
|---|---|
| `mobihop plan` / `apply` | Preview or apply a network configuration plan |
| `mobihop keygen` | Generate or inspect node identity (NodeId / identity key / tunnel key) |
| `mobihop up --config <file>` | Run the node in the foreground (Ctrl-C to stop) |
| `mobihop down` | Ask the running node to stop (same data directory) |
| `mobihop status` | Overview: known nodes, links, sessions, routes, direct/relay, traffic |
| `mobihop peers` | Peer list: virtual IP, next hop, RTT, loss, direct and agent badges |
| `mobihop routes` | Forwarding table: virtual IP and subnet routes |
| `mobihop paths` | Path switching history and reasons |
| `mobihop diag` | Local diagnostic summary |
| `mobihop audit-export` | Export audit records |
| `mobihop invite` / `join` | Generate or consume a one-link join invite |
| `mobihop relay-deploy ...` | Relay deployment: Cloudflare / self-hosted / parse / apply / instances / rollback |
| `mobihop multi --manifest <file>` | Multi-network supervisor; `--status` reads aggregate state only |
| `mobihop service install\|uninstall\|status\|start\|stop\|restart` | System service management |
| `mobihop update verify\|apply\|rollback` | Verify signed update manifest, apply an upgrade, roll back |
| `mobihop fetch-wintun` | Fetch the Wintun driver required on Windows |
| `mobihop config-ensure` | Validate / fill in basic configuration fields |
| `mobihop mcp-bridge` | Bridge entry for agent MCP integration |

> Commands and options may grow between releases; run `mobihop --help` for the current list.

## Common examples

```bash
# Identity and joining
mobihop keygen --data-dir ~/.mobihop
mobihop invite --config node.toml --blind-relay 203.0.113.10:52018=<NODE_ID> --ttl-seconds 3600
mobihop join 'mobihop://join/v1/<...>' --data-dir ~/.mobihop
mobihop up --config ~/.mobihop/mobihop.toml

# Status and diagnostics (JSON)
mobihop status --json
mobihop peers --json
mobihop routes --json
mobihop paths --json
mobihop diag --json

# Multi-instance
mobihop multi --manifest ./multi-instance.toml --status --json

# Relay deployment
mobihop relay-deploy self-hosted --public-addr 203.0.113.10:52018
mobihop relay-deploy apply --kind selfHosted --addr 203.0.113.10:52018 --blind --yes
```

## Plugin subcommands

```bash
mobihop plugin --help
mobihop plugin new hello --id com.example.hello
mobihop plugin test .
mobihop plugin keygen --out ..
mobihop plugin trust add ../plugin.pub --name local-dev
mobihop plugin pack . --key ../plugin.key
mobihop plugin inspect dist/com.example.hello-0.1.0 --json
mobihop plugin install dist/com.example.hello-0.1.0
mobihop plugin install npm:@mobihop/plugin-file-transfer@0.6.2 --json
mobihop plugin enable com.example.hello --grant-all
mobihop plugin search file-transfer --json
mobihop plugin market-validate packaging/plugin-marketplace/data --offline --json
mobihop plugin list --json
mobihop plugin rollback <id>
mobihop plugin remove <id>
```

See [Plugin authoring](../03-agents-and-plugins/plugin-authoring.md) and the [Manifest Schema](../../../mhop-plugin.schema.json) for semantics.

## Expected result and verification

- `mobihop --version` matches the installed package / release.
- `mobihop <command> --help` succeeds and its options match your script.
- Commands with `--json` parse cleanly with a JSON parser.

## Troubleshooting and security notes

- **`plugin --data-dir` in the wrong place**: place it after `plugin` and before the subcommand; do not mix it with top-level options.
- **Unsigned upgrade scripts**: always use `mobihop update verify/apply`; do not replace a running binary manually and call it upgraded.
- **Do not pass tokens as command-line arguments**: prefer environment variables or restricted files; shell history may record arguments.

---

**Previous:** [Settings & i18n](settings-and-i18n.md) · **Back:** [Docs home](../README.md) · **Next:** [Configuration reference](config-reference.md)