# Self-hosted blind relay

## When to use this

Both devices are behind NAT and cannot hole-punch. You want to run a **zero-knowledge blind relay** on your own cloud server that forwards ciphertext only and does not know the network PSK or any seed trust anchor.

## Prerequisites

- A Linux cloud server with a public IPv4 address, with `52018/udp` (or your chosen port) allowed in both the provider security group and host firewall.
- The `mobihop-relay` binary (official package for your platform, or `cargo build --release -p mobihop-relay`).
- A blind relay only forwards traffic; clients still need the same network name and PSK.

## Steps (recommended: one-shot script)

```bash
# Run at the repository root on your workstation; upload the binary, then the script installs systemd
sudo bash deploy/install-relay.sh \
  --binary target/release/mobihop-relay \
  --relay-only \
  --listen 0.0.0.0:52018 \
  --public-addr 203.0.113.10:52018
```

The script prints the `NodeId`, public address, and a ready-to-paste `[[relays]]` block. For manual setup:

```bash
sudo install -m 0755 mobihop-relay /usr/local/bin/mobihop-relay
sudo install -d -m 0700 /var/lib/mobihop-relay
sudo mobihop-relay --init --relay-only \
  --listen 0.0.0.0:52018 \
  --public-addr 203.0.113.10:52018 \
  --data-dir /var/lib/mobihop-relay
```

`--init` only creates (or reuses) the identity and prints the NodeId/address; it does not start a service. Then configure systemd:

```bash
sudo install -m 0600 /dev/null /etc/default/mobihop-relay
echo 'RELAY_ARGS="--relay-only --listen 0.0.0.0:52018 --data-dir /var/lib/mobihop-relay"' \
  | sudo tee /etc/default/mobihop-relay >/dev/null
sudo install -m 0644 deploy/mobihop-relay.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now mobihop-relay
```

## Client configuration

```toml
[[relays]]
node_id = "<RELAY_NODE_ID>"
addr    = "203.0.113.10:52018"
blind   = true
```

You can also let the node discover the blind relay NodeId at startup (leave `node_id` empty; the result is pinned in `<data_dir>/bootstrap-pins.json` and a changed identity refuses automatic switching):

```toml
[[relays]]
addr  = "203.0.113.10:52018"
blind = true
```

Or enter it in the WebUI under **Network management → Network profiles → Edit → Self-hosted relay / WSS edge room**. For a Cloudflare Worker blind relay (WSS edge room), see [Relay Deploy plugin](../03-agents-and-plugins/plugin-relay-deploy.md).

## Verification

```bash
systemctl is-active mobihop-relay
ss -lunp | grep 52018
journalctl -u mobihop-relay -n 20 --no-pager
mobihop-relay --print-node-id --data-dir /var/lib/mobihop-relay
```

A blind relay prints per-room `[stats]` every 10 seconds. Client `mobihop status` or topology should show a relayed path; `mobihop paths` records direct/relay switching reasons.

## Troubleshooting and security notes

- **Token relay vs blind relay**: a token relay starts with `--listen ... --token <ADMISSION_TOKEN>`, with admission separate from the network PSK; a blind relay uses `--relay-only` and clients do not write `relay_token`. Both forward ciphertext only.
- **UDP blocked by the ISP**: token relays can add `--ws-listen 0.0.0.0:8443 --ws-cert ... --ws-key ...` for WSS ingress (bring your own certificates). Blind relays do not support WSS ingress.
- **Firewalls**: a working relay does not prove direct reachability; open the UDP port first. Never expose relay management surfaces publicly.
- See [Services & upgrade](services-and-upgrade.md) and [Diagnostics & logs](../05-security-and-reference/diagnostics-logs.md) for more steps.

---

**Previous:** [Plugin authoring](../03-agents-and-plugins/plugin-authoring.md) · **Back:** [Docs home](../README.md) · **Next:** [Self-hosted control plane](self-hosted-control.md)