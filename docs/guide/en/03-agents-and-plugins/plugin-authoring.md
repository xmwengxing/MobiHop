# Plugin authoring

## When to use this

You want to build a MobiHop plugin: scaffold from a template, run node-free tests, generate signing keys, package and sign it, install it locally for debugging, and eventually publish to npm or a static market index.

## Prerequisites

- Rust toolchain and the plugin SDK / CLI templates in this repository; the TypeScript template is experimental.
- Refer to the [Manifest Schema](../../../mhop-plugin.schema.json) and examples under `docs/`.
- Keep private keys outside the repository. Signing a package is separate from trusting the key: `pack --key` writes the signature block and does not add the key to the trust store.

## Ten-minute walkthrough

```bash
# 1. Scaffold a project (Rust + wit-bindgen by default)
mobihop plugin new hello --id com.example.hello

# 2. Node-free tests: Mock Host asserts that the plugin calls Host APIs
cd hello
mobihop plugin test .

# 3. Generate a key and trust its public key (once; never commit the private key)
mobihop plugin keygen --out ..
mobihop plugin trust add ../plugin.pub --name local-dev

# 4. Build, package, and sign (output: dist/com.example.hello-0.1.0/)
mobihop plugin pack . --key ../plugin.key

# 5. Install and enable
mobihop plugin install dist/com.example.hello-0.1.0
mobihop plugin enable com.example.hello --grant-all
```

For development hot reload, run `mobihop plugin dev .` (build → pack → uninstall old version → install → enable; watches source changes and the node reloads within seconds).

## Manifest, permissions, and configuration

- The manifest follows `docs/mhop-plugin.schema.json` and the `docs/mhop-plugin.*.example.toml` examples, declaring ID, version, runtime, permissions, platforms, and entrypoint.
- Keep permissions minimal: declare only the Host APIs and data directories you truly need. Declaring a permission does not auto-grant it—the user reviews permissions in a dialog.
- `[config]` renders configuration controls in the WebUI; the GUI Quick Panel renders enum controls only. Never log secrets.
- Plugin UIs run in a sandboxed iframe. The message bridge verifies `event.source` and opaque origin before forwarding host calls. UIs must not bypass Host APIs to touch files or the network directly. Non-read background jobs that require confirmation should execute with a single-use server `approvalId` ticket minted after native host confirmation; self-filled `confirm: true` in an iframe does not grant approval.
- **`expose_to_agent` (native-companion only)**: defaults to `true` for compatibility. When set to `false`, agent tool bridges such as `mcp-bridge` **never** spawn a Companion process for that plugin and **never** register its tools with LLM/MCP clients (recommended for UI-orchestrated or high-risk cloud-writing plugins such as the official `relay-deploy`). This flag does not block the host plugin UI from calling Companion via the controlled `native.call` bridge, which remains subject to server permission and approval-ticket gates. Package every static asset referenced by `ui/index.html` (for example `logic.js` and `style.css`) inside the package's `ui/` directory.

## Signing, publishing, and npm

- Sign release packages with the publisher private key. Users must trust the public key via CLI; trust writes are not exposed in the UI.
- Static `index.json` supports v1 (bundle) and v2 (bundle or npm plus display metadata and bilingual `descriptionI18n`). npm installs resolve platform subpackages, SRI integrity, and Ed25519 signatures without running lifecycle scripts.
- Validation commands:

```bash
mobihop plugin market-validate packaging/plugin-marketplace/data --offline --json
mobihop plugin hash dist/com.example.hello-0.1.0
```

Publishing commands (`npm publish`, pushing tags) require separate authorization; do not present local builds as published.

## Runtime trust boundaries

- **Declarative**: UI and configuration only; no code execution.
- **Wasm Component**: sandboxed execution; capabilities are reached through Host APIs.
- **Native Companion**: runs as a local process governed by host launch, permissions, and data-directory rules. Signature and trust are strictly checked at install; remote packages have no unsigned bypass.

## Expected result and verification

- Node-free tests pass; `mobihop plugin inspect <package> --json` shows manifest, permissions, platforms, and signature state.
- After local install it appears under WebUI Installed; the permission dialog lists expected permissions and nothing runs before you enable it.
- `market-validate --offline --json` returns `ok: true`.

## Troubleshooting and security notes

- **Install reports UntrustedKey**: run `trust add` for the public key first; never use unsigned remote packages to work around it.
- **UI will not open**: check whether the plugin is enabled, whether an upgrade returned it to disabled, and whether the iframe capability is valid.
- **Test coverage**: prefer the template's node-free tests and Mock Host; do not depend on real networks or real user directories.

---

**Previous:** [Remote Desktop plugin](plugin-remote-desktop.md) · **Back:** [Docs home](../README.md) · **Next:** [Self-hosted blind relay](../04-self-hosting-and-ops/self-hosted-relay.md)