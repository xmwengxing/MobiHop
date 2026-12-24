# Plugin marketplace

## When to use this

You want to inspect installed plugins, browse the official or a third-party market index, preview an npm install, or view trusted signing keys and revocations (read-only).

## Prerequisites

- The full plugin center requires the desktop app or a complete backend with PluginStore. Mock demo mode only shows the UI and sample catalog; it does not install anything or fake trust.
- Index and npm installs need network access to the source, and the signing public key must already be in the local trust store via the CLI.
- Trust writes happen **only in the CLI**; the WebUI Trust chain tab is a read-only snapshot.

## Plugin center

Open **Plugins** (`#plugins`). There are three tabs: **Installed**, **Get plugins**, and **Trust chain**:

- **Installed**: local plugins, versions, runtime state, permissions, and enable/disable/remove actions. Opening a UI or config first shows permission review; upgrades require reviewing permissions again.
- **Get plugins**: bundled plugin catalog, npm install preview, and the **Plugin marketplace** index section. The bundled catalog contains the three official packages shipped with this build; the market index defaults to the official URL and also accepts a third-party HTTP(S) index. **Relay Deploy** (`com.mobihop.relay-deploy`) ships **only as a bundled plugin**: it is filtered out of market indexes and rejected by `install-from-index`. Always install it from **Bundled plugins** to avoid untrusted lookalike packages.
- **Trust chain**: read-only trusted keys, revoked package hashes, and audit snapshot.

![Plugin center · Installed](../../../assets/screenshots/en/16-plugins-installed.webp)

## Install from the market index

1. Open **Get plugins** and wait for the bundled catalog. In **Plugin marketplace**, confirm the index URL and click **Load index**.
2. Search or filter by category and source. Each card shows version, publisher, runtime, permissions, npm package or bundle source, and signing key ID.
3. Click **Preview & install**. Verify the permissions and signing fingerprint before confirming; only then is the package downloaded and verified.
4. Return to **Installed**, review permissions, and enable it. Both the enable and load-at-startup switches live in the permission dialog; nothing is turned on automatically.

![Plugin center · Get plugins and marketplace](../../../assets/screenshots/en/17-plugins-market.webp)

## Install from npm

Below the bundled catalog is an npm spec field (for example `npm:@mobihop/plugin-file-transfer@0.6.2` or `pkg@version`) and an optional registry. **Resolve & preview** fetches npm metadata, platform subpackages, SRI integrity, and signing trust status **without writing to the plugin store**. Confirm and install afterward; the host rejects packages that are unsigned, use an unknown key, are revoked, or do not support this platform.

For offline or scripted setups, use the CLI:

```bash
mobihop plugin trust add <publisher.pub> --name "<publisher>"
mobihop plugin install npm:@mobihop/plugin-file-transfer@0.6.2 --json
mobihop plugin search file-transfer --json
mobihop plugin market-validate packaging/plugin-marketplace/data --offline --json
```

## Trust chain and signatures

- Publishers sign packages with their private key; users add the public key to the local trust store with `mobihop plugin trust add`.
- Install and upgrade verify the package hash, signature record, and revocation state. Revoking a key or package converges affected plugins to unavailable.
- The Trust chain tab only shows the current snapshot and offers no write action. Never commit private keys or send them over chat.

![Plugin center · Trust chain](../../../assets/screenshots/en/18-plugins-trust.webp)

## Expected result and verification

- The new plugin appears under Installed but is disabled by default; opening it shows the requested permissions.
- Signature, hash, and platform checks pass; an unsigned or unknown-key package is rejected.
- `mobihop plugin list --json` matches the page.

## Troubleshooting and security notes

- **"Plugin store unavailable"**: the backend has no PluginStore (minimal Docker image or Mock mode), not a network failure.
- **No strict-signature bypass**: remote packages require Ed25519 verification; only local development packages may use explicit `--allow-unsigned`.
- **A third-party index is discovery only**: hosting an index does not make packages trustworthy; install still checks hash and signature.
- The v2 index template and validation scripts live in `packaging/plugin-marketplace/`.

---

**Previous:** [Remote agent](remote-agent.md) · **Back:** [Docs home](../README.md) · **Next:** [File Transfer plugin](plugin-file-transfer.md)