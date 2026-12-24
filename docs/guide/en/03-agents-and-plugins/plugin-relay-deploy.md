# Relay Deploy plugin

## When to use this

You want to deploy or switch a reachability point for NAT-to-NAT networks: create a Cloudflare blind relay through a guided wizard, generate a self-hosted VPS install script, paste existing deployment output, run confirmed rollback/delete/monitor-password resets, or manage edge-preferred IPs partitioned by verified domain and port.

**Relay Deploy** (`com.mobihop.relay-deploy`) is an **official bundled native-companion plugin** shipped inside installers. It is distributed only through the bundled catalog—external market index entries for it are filtered out and `install-from-index` rejects them. Its tools are **not exposed to agent/MCP bridges** (`expose_to_agent = false` in the manifest: `mcp-bridge` neither spawns a Companion for it nor registers its deployment tools). Cloud writes run only through the user-visible plugin UI with native host confirmation.

## Prerequisites

- The official bundled **Relay Deploy** plugin (`com.mobihop.relay-deploy`, version `0.2.x`) is installed and enabled under **Plugins → Get plugins → Bundled plugins**. Review and grant the requested permissions: `native_rpc`, `native_data_dir`, `relay_apply`, `network_read`, and `device_read`.
- The plugin runs as a single long-lived Companion managed by the host. **Heavy CLI subcommands (`cloudflare` / `rollback` / `instances` / `self-hosted`) require the local node to be running and this plugin enabled** (the CLI uses the local control API's Bearer job proxy and never spawns its own Companion). The only fully offline subcommand is `parse`.
- Cloudflare deployments need an API token with Workers Scripts Edit, D1 Edit, Zone Read, and DNS Edit permissions (a `cfut_` user token or `cfat_` account token) plus an Active zone on that account. Account auto-discovery optionally uses Account Settings Read. Zone-less tokens can pass an explicit 32-character account ID.
- Self-hosted VPS deployments need a public Linux server with systemd. You run the generated script yourself; MobiHop never touches or stores SSH credentials for your server.

## Steps (GUI)

The plugin UI adapts to the host surface (`surface`) passed by the host:

- **Full WebUI / standalone window**: three main tabs (**My Relays**, **Add Relay**, **Preferred IPs**) plus a secondary **Accounts & Advanced Settings** tab where low-frequency forms live in collapsible drawers.
- **Quick Panel (GUI)**: renders only a compact read-only status summary, an existing-relay switcher, and buttons that jump to the full console (`host.open.webui`). Token, D1, and load-test forms are **removed from the DOM** in GUI surface.

![Plugin center · Get plugins](../../../assets/screenshots/en/17-plugins-market.webp)

### My Relays overview and undo

- Review the current endpoint, saved relays, and active background jobs. Applying a relay opens a native host confirmation that states clearly whether the operation **replaces the current WSS edge endpoint** (noting that an existing custom domain and pinned IP are replaced) or **adds/updates a UDP relay**, and whether cloud monitoring reporting is enabled. `warnings` and `requiresRestart` are shown verbatim.
- After a successful write, the host stores a **non-secret snapshot** of the previous configuration. Clicking **Undo last endpoint change** (host banner button or plugin overview button, `relay.endpoint.undo`) confirms once and restores those non-secret fields via the single Core config write path (with optimistic `revision` check). The `monitoring_token` is left untouched (`monitoringToken` stays `null` in the restore update) and keeps its previous value. The snapshot holds only the latest pre-apply state.

### Three-step Add Relay wizard (Cloudflare / VPS / paste)

1. **Step 1 (source & credential)**: choose Cloudflare blind relay, self-hosted VPS relay, or paste existing output. Cloudflare lets you pick a saved account from a dropdown (0 manual fields) or type a new API token (1 manual field); VPS asks only for the server public address (1 manual field); paste mode asks only for the output text (1 manual field).
2. **Step 2 (target & options, prefilled)**: domain is suggested/prefilled from account zones, Worker name defaults to `mobihop-edge-relay` with datalist suggestions, and signaling-only mode (keeping the monitor dashboard) is on by default. D1 name, monitor password/token overrides, save-account, and domain-move override live inside a collapsed advanced section. Paste mode can preview-parse locally in memory.
3. **Step 3 (run & apply)**: clicking deploy runs the **plan confirmation flow**:
   - Companion runs a read-only preflight (`cf_plan`) and stores locked target account, Worker, domain, rollback version, and non-secret change summaries in an in-memory plan (10-minute TTL). Secret parameters live only in memory and are wiped when consumed, discarded, or expired.
   - The host fetches the authoritative non-secret `plan_get` summary and shows **one** native confirmation dialog. After approval the host mints a single-use `approvalId` via a Bearer-protected endpoint and forwards the job. Self-filled `confirm: true` or forged tickets from an iframe never pass: `/ui/rpc` enforces tickets for non-read jobs and stamps `confirm` itself after approval.
   - Plan execution is atomic and single-use (queue-full admission failures return a plan to `pending`). Jobs run in a bounded queue (4 concurrent + 16 queued) with `busy` rejection (HTTP 429, `code: "busy"`) on overflow, per-target resource locks, cooperative cancellation at safe checkpoints with compensation, and honest `partialChanges` reporting.
4. **Endpoint write and password hygiene**:
   - Cloudflare endpoints write `edge_url` (WSS room, resetting old fixed IP to `autoDns`). Non-blind tokens go through write-only `relayToken` (`relay_token`, requires restart and reported in `requiresRestart`). Self-hosted endpoints write `[[relays]]`.
   - Generated or reset monitor passwords **never** appear in plugin pages or job result bodies. Jobs return a short-lived single-use `secretHandle` (2-minute TTL). Clicking **View password in host window** reveals it once into a **top-level host modal** with a copy button (`relay.secret.reveal` or the Bearer `secrets/reveal` endpoint). Plaintext never re-enters the iframe DOM.
5. **Paste existing output**: parsed by a shared real `toml` parser supporting `MOBIHOP_RELAY_*`, JSON lines, and `[[relays]]` snippets (IPv6 auto-bracketed; placeholder tokens or missing non-blind tokens yield `ok: false` with a reason).

### Rollback, delete, and monitor password reset (advanced drawer)

- **Rollback** (`cf_rollback`) and **delete** (`cf_worker_delete`) also use plans: preflight verifies the target Worker is an MobiHop relay (protecting other business Workers in the same account) and pins an exact `targetVersionNumber` (candidate list in `preflight.availableVersions`). Rollback re-reads the active deployment and warns that D1 schema, custom-domain bindings, and local secrets do not roll back with code. Delete removes only the specified `(account, worker)` from local records and cleans that domain's local secrets without touching other domains' settings.
- **Monitor password reset** (`cf_password_reset`) writes a temporary one-time `MONITOR_SETUP_TOKEN` Worker secret, calls `/auth/reset` (bounded retries only on 429/5xx/network errors; never retries 401 to avoid rate limits), updates the restricted local secret store while preserving `MONITOR_TOKEN`, and **always deletes the temporary secret** on success, failure, or cancellation. Failed candidate passwords are never persisted.
- Non-secret execution steps are recorded in a `deployment-runs.json` journal (`deployment_runs` read-only tool), and stale `running` records recover to `interrupted` on restart. Non-secret job metadata is persisted under restricted storage (`interrupted` for unfinished jobs after restart); corrupt history files are quarantined instead of silently overwritten.

### Edge-preferred IPs

- **Partitioned by verified target**: entries merge and trim **per `(targetDomain, port)` partition**, keyed by `(targetDomain, port, ip)`. Probing domain A never overwrites or evicts domain B's IPs, and deleting an IP in one partition leaves other partitions' identical IP intact. Legacy untagged entries stay in an isolated "unbound target" partition (`.bak` backup is kept on next write) and cannot be pinned in one click until verified for a target.
- **Sources and privacy**: source metadata loads automatically on open (local embedded asset, no network request) and shows the actual source count. Only **3 recommended low-noise sources** are preselected (a quick-select button restores them), with operator and keyword filters and collapsible categories. The page displays a privacy/traffic notice (external sources see your public IP; load tests consume downstream bandwidth). Load testing stays off by default inside an advanced fold.
- **SSRF protection**: source URLs must be HTTPS without credentials. **All** resolved DNS addresses must be public (blocking DNS rebinding to private addresses); TCP connects are pinned to a verified public IP (`.resolve` with domain SNI), redirects are followed manually hop-by-hop allowing only HTTPS public targets (never `https` to `http` downgrade) with bounded hops and streamed body limits. Public-IP classification uses the single shared implementation across Core and plugin (no false blocking of all `192.0.0.0/16`; rejects private, CGNAT, loopback, reserved, and special-purpose ranges).
- **Probe authenticity**: stage-two `/health` checks `service == "mobihop-edge-relay"` and a sane `apiVersion` (`verified`); legacy responses missing `service` are recorded as `unknown` with a summary warning, while responses explicitly belonging to another service are rejected. Throughput units are **MiB/s** (`steadyMiBPerSec`).
- **Application guard**: clicking apply checks both on the host and in Core that the IP's verified `targetDomain` and `port` match the current `custom` edge target (Core endpoint `POST /api/v1/relay/edge-ips/apply` is Bearer-only and rejects cross-domain, cross-port, and non-public writes). Mismatches are never applied silently: an explicit "switch target domain first, then apply" confirmation flow is offered. The narrow read-only host API `relay.edge_config.get` (requires `network.read`) exposes `edgeUrl`/fixed IP only in `custom` mode and never returns edge domains or IPs in other modes.

### Self-contained VPS script

The generated Linux + systemd bash script embeds the repository's `deploy/mobihop-relay.service` at compile time, so the server **does not need a repository clone or `deploy/` directory**:

1. By default it installs `./mobihop-relay` from the current directory or the binary pointed to by `MOBIHOP_RELAY_BIN` (download from Releases or build yourself; the script never guesses binary download URLs).
2. On servers with a Rust toolchain installed, you can explicitly set `MOBIHOP_RELAY_BUILD_FROM_SOURCE=1` to let it shallow-clone the public repository and run `cargo build --release -p mobihop-relay` when the binary is missing.
3. It runs `mobihop-relay --init`, writes restricted `/etc/default/mobihop-relay` and the systemd unit, enables and restarts the service, and prints trailing `MOBIHOP_RELAY_NODE_ID`, `MOBIHOP_RELAY_ADDR`, and machine-readable `MOBIHOP_RELAY_RESULT_JSON` lines. For non-blind relays the token is extracted into the separate write-only `relay_token` field rather than into `[[relays]] token=` snippets.

## CLI path

Commands authenticate to the local loopback control API (`http://127.0.0.1:19900` by default) with the Bearer token file in `--data-dir` (default `~/.mobihop`). `--yes` is the CLI's explicit non-interactive confirmation (equivalent to `confirm=true`); on the local API path the server stamps `confirm` after internal Bearer approval.

```bash
# Cloudflare deploy (requires running local node + enabled plugin; --yes required; token via env)
MH_CLOUDFLARE_TOKEN='<token>' MH_CLOUDFLARE_ACCOUNT_ID='<32-char-account-id>' \
  mobihop relay-deploy cloudflare --domain relay.example.com --yes

# Optional: signaling-only mode, custom Worker/D1 name and clean JSON stdout (progress on stderr)
mobihop relay-deploy cloudflare --domain relay.example.com --signaling-only --json --yes

# Generate VPS self-hosted install script (runs in node Companion; needs node + plugin; no Cloudflare call)
mobihop relay-deploy self-hosted --public-addr 203.0.113.10:52018 --blind

# Parse deployment output: the ONLY fully offline subcommand (no node, no token file, no plugin needed)
mobihop relay-deploy parse --output "$(cat relay-init.txt)" --json
# Or via stdin:
# cat relay-init.txt | mobihop relay-deploy parse --json

# Apply endpoint to local config (Core single write path POST /api/v1/relay/deploy/apply; --yes required)
mobihop relay-deploy apply --kind selfHosted --addr 203.0.113.10:52018 --blind --yes
mobihop relay-deploy apply --kind cloudflareEdgeRoom --addr relay.example.com --yes

# List existing instances (requires running node + plugin; pure read)
mobihop relay-deploy instances

# Roll back failed deployment (requires running node + plugin; --yes required; optional --version-number)
mobihop relay-deploy rollback --worker-name mobihop-edge-relay --yes
```

Notes:

- The CLI **never** spawns its own Companion. If the node is stopped or the plugin is missing, disabled, or lacks permissions, commands fail explicitly with start/install guidance (`self-hosted`, `cloudflare`, `instances`, and `rollback` tell you to start the node first). `parse` works completely offline.
- When the job queue is full (`busy`), the local API returns HTTP 429 (`code: "busy"`) and the CLI exits non-zero with a retry hint instead of flooding jobs.
- Non-blind relay admission tokens use the write-only `relayToken` config field (supported by plugin UI and Core `apply` API; CLI `apply` flags are `kind`, `addr`, `node-id`, `blind`). Snapshots return only `relayTokenConfigured: true` and never echo the token.

## Expected result and verification

- After plan execution completes, the result view shows the endpoint and `verification` checks (`healthOk` / `modeMatched` on `/health`, plus `wss101Ok` WebSocket upgrade). Failed verification is reported honestly as a warning, never faked as success.
- Signaling-only mode can be checked via `signalingOnly` in the result and `features.signalingOnly` in `/health`, with D1 monitor database and dashboard retained.
- After `apply`, **Network management → Network profiles** reflects the change: `edgeUrl` (`[edge].url`) for Cloudflare, `relays` (`[[relays]]`) for self-hosted. Non-blind tokens and monitor passwords are write-only and never echoed.
- After Companion or node restart, non-secret job history and `deployment_runs` records remain inspectable and interrupted work is marked `interrupted`.

## Troubleshooting and security notes

- **Token and secret hygiene**: Cloudflare tokens are write-only and stored in restricted files under `data_dir/relay-secrets/` (Unix `0600`, Windows restricted ACLs, cross-process OS locks, atomic writes, `.bak` of valid JSON only, corrupt files never overwritten by empty data). Temporary `MONITOR_SETUP_TOKEN` values are not persisted locally and are removed from the Worker.
- **Agents cannot invoke deployment tools**: `expose_to_agent = false` keeps deploy/delete/account tools out of MCP/LLM tool bridges; a human user must confirm in the host UI.
- **Business Worker protection**: rollback and delete only operate on Workers confirmed by the local ledger or `/health` relay identity; other Workers are rejected.
- **Do not mix config locations**: Cloudflare uses `[edge]` (WSS edge room); self-hosted UDP/TCP relays use `[[relays]]`; non-blind admission tokens use top-level `relay_token` (see [Configuration reference](../05-security-and-reference/config-reference.md)).
- For manual setup see [Self-hosted relay](../04-self-hosting-and-ops/self-hosted-relay.md), [Docker & NAS](../04-self-hosting-and-ops/docker-and-nas.md), and the [CLI reference](../05-security-and-reference/cli-reference.md).

---

**Previous:** [File Transfer plugin](plugin-file-transfer.md) · **Back:** [Docs home](../README.md) · **Next:** [Remote Desktop plugin](plugin-remote-desktop.md)
