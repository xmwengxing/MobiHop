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
>
> In HTTP transport mode (`mcp-bridge http`), the bridge binds loopback IPs only and requires an `Authorization: Bearer` header. The first start creates `<data-dir>/mcp-http.token` (mode `0600` on Unix); configure MCP clients to read the token from this file. A corrupt token file causes an explicit error rather than being silently overwritten.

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

# Relay deployment (heavy subcommands need a running node and enabled plugin)
MH_CLOUDFLARE_TOKEN='<token>' MH_CLOUDFLARE_ACCOUNT_ID='<account-id>' \
  mobihop relay-deploy cloudflare --domain relay.example.com --yes --json
mobihop relay-deploy self-hosted --public-addr 203.0.113.10:52018
mobihop relay-deploy instances
mobihop relay-deploy rollback --worker-name mobihop-edge-relay --yes
# parse is fully offline (no node, token file, or plugin); apply uses the single Core write path
mobihop relay-deploy parse --output "$(cat relay-init.txt)" --json
mobihop relay-deploy apply --kind selfHosted --addr 203.0.113.10:52018 --blind --yes
```

Execution model and security boundaries for `relay-deploy` subcommands:

- **Single Companion process**: `cloudflare`, `self-hosted`, `instances`, and `rollback` go through the local control API Bearer job proxy (`POST /api/v1/relay-deploy/jobs` and polling `GET .../jobs/{id}`) into the Companion already managed by the node. The CLI **never** spawns its own Companion. If the node is not running they print a clear start-node hint; missing, disabled, or under-permissioned plugins (`native.rpc`, `native.data_dir`) fail explicitly.
- **`--yes` semantics**: `cloudflare`, `rollback`, and `apply` require `--yes` (otherwise they refuse to run). For CLI local API calls, `--yes` is confirmed by a server-internal Bearer approval ticket and `confirm: true` is stamped on the server. By contrast, non-read actions from a plugin iframe require native host confirmation plus a single-use `approvalId` ticket (self-filled `confirm` is ignored). `--yes` never prints Cloudflare tokens to stdout (`--json` keeps stdout pure JSON and writes progress to stderr).
- **`parse` is fully offline**: parses `MOBIHOP_RELAY_*`, JSON, or TOML snippets from stdin or `--output` without reading token files, connecting to a node, or requiring the plugin. Extracted non-blind tokens go into the separate `relay_token` result field, never into `[[relays]]` snippets.
- **`apply` and write-only tokens**: `apply` calls Core `POST /api/v1/relay/deploy/apply` (`--yes` required) with `--kind` (`cloudflareEdgeRoom` or `selfHosted`), `--addr`, and optional `--node-id` / `--blind`. Write-only admission tokens use `relayToken` via the Core apply API or plugin UI (the CLI `apply` subcommand has no `--relay-token` flag). `relay_token` is never echoed and requires a restart when changed.
- **Queue and rate limits**: the Companion queue is bounded at 4 concurrent + 16 queued jobs. A full queue returns `busy` (HTTP 429, `code: "busy"` on the local API) and the CLI exits non-zero with a retry hint. Safe-checkpoint cancellation and compensation reporting are supported. All deployment tools also declare `expose_to_agent = false` so `mcp-bridge` does not expose them to agents. See the [Relay Deploy plugin guide](../03-agents-and-plugins/plugin-relay-deploy.md) for details.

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