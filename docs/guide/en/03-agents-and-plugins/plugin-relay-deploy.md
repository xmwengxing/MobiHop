# Relay Deploy plugin

## When to use this

You want to deploy a reachability point for NAT-to-NAT networks from the GUI: create a Cloudflare blind relay, generate a VPS install command, parse and apply the result, roll back, or manage edge-preferred IPs and throughput tests.

## Prerequisites

- The official bundled plugin **Relay Deploy** (`com.mobihop.relay-deploy`, example version `0.1.0`) is installed and enabled.
- The Cloudflare path needs an API token with Workers / D1 / custom-domain permissions and a managed domain. The self-hosted path needs a public cloud VPS; you execute the generated script yourself and MobiHop stores no SSH credentials.
- Supply the Cloudflare token through environment variables or the deploy form—never as a command-line argument or in Git.

## Steps (GUI)

1. Install **Relay Deploy** under **Plugins → Get plugins**, review permissions (for example `native_rpc`, `native_data_dir`, `relay_apply`, `network_read`, `device_read`), and enable it.
2. Open the plugin UI. Save a Cloudflare account under **Deployment instances & accounts**, or pick Cloudflare / VPS under **Deployment method**.
3. **Cloudflare**: enter the token and subdomain, choose a managed domain, and optionally enable signaling-only mode (forwards signaling frames only; business traffic bypasses this relay while cloud monitoring stays). Review and confirm deployment.
4. **Self-hosted VPS**: generate the install command, run it on the server, then paste the output back. The plugin parses and fills in the reachability point.
5. On the result page click **Apply as current reachability point** (the host shows a native second confirmation), or copy the generated snippet into **Network management → Network profiles → Edit → WSS edge room / Self-hosted relay**.
6. In **Edge-preferred IPs & throughput**, add candidate sources or paste custom IPs, run TCP pre-filter → TLS(SNI) + `/health` check → optional throughput test, and save with the entry cap and overwrite rule. Apply one as the fixed connect IP if desired.

![Plugin center · Get plugins](../../../assets/screenshots/en/17-plugins-market.webp)

## CLI path

```bash
# Cloudflare deployment (requires --yes; token via environment)
MH_CLOUDFLARE_TOKEN='<token>' MH_CLOUDFLARE_ACCOUNT_ID='<account>' \
  mobihop relay-deploy cloudflare --domain relay.example.com --yes

# Self-hosted VPS: generate an install command (no server credentials leave your machine)
mobihop relay-deploy self-hosted --public-addr 203.0.113.10:52018

# Paste the script output back to fill in the reachability point
mobihop relay-deploy parse --output "$(cat relay-init.txt)"

# Apply as the current reachability point (requires --yes)
mobihop relay-deploy apply --kind selfHosted --addr 203.0.113.10:52018 --blind --yes

# List existing instances to avoid duplicates
mobihop relay-deploy instances

# Roll back a failed deployment
mobihop relay-deploy rollback --yes
```

> Heavy subcommands run as companion jobs inside the plugin; `apply` still goes through the local control API's single write path. The node and plugin must use the same data directory. If the plugin is not installed or enabled, commands fail explicitly and print the install hint.

## Expected result and verification

- The plugin UI reports success and `instances` lists a single active instance.
- The node config contains the matching `[edge]` or `[[relays]]` entry, and Overview no longer shows a persistent failure path.
- In signaling-only mode, confirm `signalingOnly` in the deploy result and `features.signalingOnly` in `/health`.

## Troubleshooting and security notes

- **Cloudflare token handling**: tokens are write-only, stored in `data_dir/relay-secrets/` (0600), and returned masked. The monitor password is usually shown once—save it immediately.
- **Avoid duplicate deployment**: keep one relay instance per network/account and check existing instances first.
- **Do not confuse transports**: Cloudflare uses WSS `[edge]`; self-hosted relays use UDP `[[relays]]`.
- For more steps, see [Self-hosted relay](../04-self-hosting-and-ops/self-hosted-relay.md) and [Docker & NAS](../04-self-hosting-and-ops/docker-and-nas.md).

---

**Previous:** [File Transfer plugin](plugin-file-transfer.md) · **Back:** [Docs home](../README.md) · **Next:** [Remote Desktop plugin](plugin-remote-desktop.md)