# MobiHop Plugin Marketplace

> Generated file — do not edit by hand. Change `data/plugins/*.yml` and run `npm run build`.

Submit plugins via YAML-only pull requests. Every package is installed only after Ed25519 signature verification against the local trust store; unsigned remote/npm plugins are rejected.

| Plugin | ID | Version | Category | Runtime | Platforms | Publisher | Source |
| --- | --- | --- | --- | --- | --- | --- | --- |
| [File Transfer](https://github.com/xmwengxing/MobiHop) | `com.mobihop.file-transfer` | 0.6.2 | file-transfer | native-companion | windows, linux, macos | Official | npm:@mobihop/plugin-file-transfer |
| [Relay Deploy](https://github.com/xmwengxing/MobiHop) | `com.mobihop.relay-deploy` | 0.1.0 | networking | native-companion | windows, linux, macos | Official | npm:@mobihop/plugin-relay-deploy |
| [Remote Desktop](https://github.com/xmwengxing/MobiHop) | `com.mobihop.remote-desktop` | 0.11.70 | remote-access | native-companion | windows, linux, macos | Official | npm:@mobihop/plugin-remote-desktop |

## Install

```bash
# Search the official index
mobihop plugin search file

# Install a signed npm package (requires trust in the signing key)
mobihop plugin trust add official-plugin-sign.pub --name official-plugin-sign
mobihop plugin install npm:@mobihop/plugin-file-transfer@0.6.2 --yes
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for submission rules and `index.json` for the machine-readable catalog.
