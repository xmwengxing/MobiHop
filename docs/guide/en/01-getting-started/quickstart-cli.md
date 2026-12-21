# Quick start · CLI

## When to use this

You are deploying MobiHop on a headless Linux server, NAS, or automation script and want to generate an identity, join with a single invite link, and start the node from the CLI.

## Prerequisites

- `mobihop` is installed (npm package `@mobihop/cli`, official installer, or source build).
- Administrator / root privileges are required to create the TUN interface.
- A data directory (for example `~/.mobihop`) and an invite link from another running node; or the network name, PSK, and seed/relay parameters from an administrator.

## Steps

### 1. Generate an identity (optional; `join` does this automatically)

```bash
mobihop keygen --data-dir ~/.mobihop
```

Keep the NodeId and identity public key; the private key stays in the data directory and must not be shared.

### 2. Generate an invite (on an existing node)

```bash
mobihop invite --config node.toml \
  --blind-relay 203.0.113.10:52018=<RELAY_NODE_ID> \
  --virtual-ipv4 10.77.0.2/24 \
  --ttl-seconds 3600
```

- For a blind relay use `--blind-relay <ADDR>=<NODE_ID>`; for a seed trust anchor use `--seed <ADDR>=<NODE_ID>=<PUBKEY>` (repeatable).
- The command prints a `mobihop://join/v1/...` URI, which is a join credential. Transfer it only over a secure channel.
- Add `--dry-run` to inspect a redacted preview first.

### 3. Join on the new machine

```bash
mobihop join 'mobihop://join/v1/<...>' \
  --data-dir ~/.mobihop \
  --virtual-ipv4 10.77.0.2/24
mobihop up --config ~/.mobihop/mobihop.toml
mobihop peers
```

`join` validates the URI, reuses or creates an identity, and atomically writes `mobihop.toml`. It refuses to overwrite an existing config unless `--force` is given. `--dry-run` prints a redacted TOML preview without writing files.

### 4. Automate with JSON

Most read-only commands accept `--json`:

```bash
mobihop status --json
mobihop peers --json
mobihop routes --json
```

See the [CLI reference](../05-security-and-reference/cli-reference.md) for the full command list.

## Expected result and verification

- `mobihop status` reports at least one known peer and one link.
- `mobihop peers` lists the peer's virtual IP, RTT, loss, and direct/relayed badge.
- `ping <peer virtual IP>` succeeds.

## Troubleshooting and security notes

- Startup fails without TUN privileges; run `mobihop up` with `sudo` or an elevated terminal.
- A blind-relay invite writes `[[relays]] blind = true` with no `relay_token` and no seed.
- If `join` reports an address change, restart the node to apply it. Field reference: [Configuration reference](../05-security-and-reference/config-reference.md).
- `mobihop invite` creates an offline link; for temporary sessions with disconnect support use the GUI / WebUI or control API.

---

**Previous:** [Quick start · GUI](quickstart-gui.md) · **Back:** [Docs home](../README.md) · **Next:** [Overview & topology](../02-core-features/overview-topology.md)