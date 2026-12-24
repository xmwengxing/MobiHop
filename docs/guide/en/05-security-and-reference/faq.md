# FAQ

## When to use this

You want a quick answer about concepts or behavior: how MobiHop differs from a VPN, invites vs. revocation, whether you need a server, and why documentation screenshots show demo data.

## Product and usage

**Q: Does MobiHop route all my internet traffic?**
A: No. It manages only the `mobihop0` virtual interface and explicitly configured routes. Only when you enable an exit node is non-mesh traffic steered to a remote exit, and the default is fail-closed.

**Q: Do I need a public server or seed?**
A: Not on the same LAN or when hole punching works. Across NAT without hole punching you need at least one reachability point (self-hosted UDP relay, blind relay, or WSS edge room). A blind relay needs no seed trust anchor.

**Q: My invite link expired—what now?**
A: Generate a new invite. Leaving the lifetime blank means no expiry; the default 2 hours simply limits exposure if a link leaks.

**Q: Why is my old `official` edge config or invite link rejected after upgrading?**
A: The hosted official default (signaling-only) line and its daily signed preferred-IP service have been retired and removed from the client. For a hard, explicit cutover, configs containing `mode = "official"` or `connect_ip_mode = "official_auto"`, profiles holding `official` / `officialAuto`, and invites carrying `edge_mode = "official"` now fail with a clear error instead of silently falling back to an empty custom address. To recover: change `[edge]` to `mode = "custom"` with your own WSS domain (or delete `[edge]`), or use a self-hosted UDP relay, blind relay, or Seed and generate a fresh invite.

**Q: After "Disconnect this device", can it come back?**
A: Possibly. With a shared PSK, disconnect only blocks it locally and drops the link; it is not cryptographic revocation. To invalidate an old member permanently, **rotate the network key**, after which every device rejoins.

**Q: Why do documentation screenshots show "Demo data"?**
A: Screenshots are generated automatically in Mock mode with no real node and no real addresses or credentials. A live node shows real state.

**Q: Why is a platform capability missing?**
A: Capabilities vary by platform and build (especially the minimal Docker image). The Compatibility page states support explicitly instead of showing a broken toggle.

## Installation and platforms

**Q: Does Windows need an extra driver?**
A: The official installer bundles `wintun.dll`. Source or manual deployments must supply it themselves; `mobihop fetch-wintun` can help.

**Q: Root package or Docker on a NAS?**
A: Prefer Docker Compose on models with Container Manager (simple deployment, persistent volumes). Use the DSM root package on older armv7 or non-Docker models. The minimal Docker image does not include plugins or agents.

**Q: How do I autostart on Linux?**
A: `sudo mobihop service install` registers systemd (rc.d on DSM); verify with `mobihop service status`.

## Security and plugins

**Q: Can a plugin bypass signature checks?**
A: Remote and npm packages have no unsigned bypass. First trust the publisher key with `mobihop plugin trust add <pub>` and pass verification. Only local development directory packages may use explicit `--allow-unsigned`.

**Q: Why can't I add keys on the Trust chain tab?**
A: Trust writes only happen in the CLI; the WebUI is a read-only snapshot so a browser session cannot silently expand the trust store, and CLI actions are auditable.

**Q: Can agents run arbitrary commands?**
A: They are constrained by sandbox directories, command blocklists, approvals, and a kill switch. Start with read-only capabilities, review policy, then open more.

**Q: Is a self-hosted control plane required?**
A: No. It suits teams needing per-device registration/revocation, ACLs, and audit; individuals or small trusted groups can use the shared PSK.

## Documentation and feedback

**Q: What if Chinese and English docs disagree?**
A: Docs are a 1:1 mirror in the repository and verified by `node scripts/check-docs.mjs` for file sets, links, images, and navigation. Corrections are welcome.

**Q: Found outdated or wrong documentation?**
A: Note the section, command, version, and symptom. For real issues include a redacted diagnostics bundle and reproduction steps—never attach tokens, PSKs, or private keys.

---

**Previous:** [Troubleshooting](troubleshooting.md) · **Back:** [Docs home](../README.md) · **Next:** [Docs home](../README.md)
