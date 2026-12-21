# MobiHop Documentation (English)

Connect computers, NAS devices, and servers across networks into **one end-to-end encrypted virtual LAN**. MobiHop does not replace your default route or capture all system traffic; direct peer-to-peer links are preferred, with blind relays as automatic fallback.

> Read in Chinese: [中文文档](../zh/README.md)

## Start by goal

1. **First time here**: [Introduction](01-getting-started/introduction.md) → [Installation](01-getting-started/installation.md) → [Quick start · Quick Panel](01-getting-started/quickstart-gui.md)
2. **Scripts or headless machines**: [Quick start · CLI](01-getting-started/quickstart-cli.md)
3. **Already connected, want more control**: [Overview & topology](02-core-features/overview-topology.md) → [Network management](02-core-features/network-management.md) → [Routing & exit](02-core-features/routing-and-exit.md)
4. **Relay / control plane / operations**: [Self-hosted blind relay](04-self-hosting-and-ops/self-hosted-relay.md) → [Services & upgrade](04-self-hosting-and-ops/services-and-upgrade.md) → [Docker & NAS](04-self-hosting-and-ops/docker-and-nas.md)
5. **Plugins & agents**: [Agent hub](03-agents-and-plugins/agent-hub.md) → [Plugin marketplace](03-agents-and-plugins/plugin-marketplace.md) → [Plugin authoring](03-agents-and-plugins/plugin-authoring.md)
6. **Need help**: [Troubleshooting](05-security-and-reference/troubleshooting.md) · [FAQ](05-security-and-reference/faq.md) · [Compatibility](05-security-and-reference/compatibility.md)

## Navigate by role

| Role | Recommended reading order |
|---|---|
| **Everyday user** | Introduction → Installation → Quick start · Quick Panel → Overview & topology → Network management → Diagnostics & tuning → Routing & exit → Settings & i18n → FAQ |
| **Power user / operator** | Quick start · CLI → CLI reference → Configuration reference → Self-hosted relay → Control plane → Services & upgrade → Docker & NAS → Performance tuning → Security & ACL → Logs & diagnostics |
| **Plugin / agent developer** | Agent hub → Remote agent → Plugin marketplace → Official plugins (File Transfer / Relay Deploy / Remote Desktop) → Plugin authoring → [Plugin authoring](03-agents-and-plugins/plugin-authoring.md) |

## Documentation map

- **01 · Getting started**: introduction, installation, GUI quick start, CLI quick start
- **02 · Core features**: overview & topology, network management, routing & exit, diagnostics & tuning, Wake-on-LAN
- **03 · Agents & plugins**: agent hub, remote agent, plugin marketplace, File Transfer, Relay Deploy, Remote Desktop, plugin authoring
- **04 · Self-hosting & ops**: blind relay, control plane, services & upgrade, Docker & NAS, performance tuning
- **05 · Security & reference**: security & ACL, logs & diagnostics, settings & i18n, CLI reference, configuration reference, compatibility, troubleshooting, FAQ

> Run `node scripts/check-docs.mjs` from the repository root to verify the Chinese/English mirror, internal links/images, and screenshot manifest. Verify screenshots with `node ui/scripts/capture-docs-screenshots.mjs --verify`.

---

**Back:** [Documentation hub](../README.md)