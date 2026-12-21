# Self-hosted control plane

## When to use this

Your team needs per-device registration and revocation, virtual IP assignment, ACL policy distribution, and audit—not just a network-wide shared PSK. The control plane is optional; MobiHop works without it.

## Prerequisites

- A Linux host that can run `mobihop-control` with a writable data directory (embedded SQLite; no external database).
- TLS certificates for production, either directly via `--tls-cert/--tls-key` or behind a TLS reverse proxy. Plain HTTP is allowed for loopback debugging only.
- A planned network name and virtual address pool that do not conflict with existing networks.

## Start the control plane

```bash
mobihop-control --listen 127.0.0.1:19900 \
  --data-dir /var/lib/mobihop-control \
  --network my-net \
  --pool 10.77.0.0/24
```

In production, run `mobihop-control` under systemd or a container with TLS configured, and keep `--listen` on a trusted network or behind a reverse proxy. Back up `--data-dir`, which holds the SQLite database and control-plane metadata.

## Connect nodes

Add to the node's `node.toml`:

```toml
control_endpoint = "https://control.example.com:19900"
control_heartbeat_ms = 5000     # <=10s so revocation takes effect within 30s
```

Restart the node; it registers with the control plane and sends heartbeats. Keep clocks synchronized with NTP to avoid certificate and heartbeat validation issues.

## Expected result and verification

- Control-plane logs show node registration and heartbeats; `mobihop status` on the node reports the control-plane connection state.
- Revoking a device on the control plane cuts its access within about 30 seconds; register and grant again if needed.
- Traffic denied by ACL fails, while allowed traffic forwards normally.

## Troubleshooting and security notes

- **Control plane unavailable**: nodes keep running with local configuration but cannot receive new registration/revocation/ACL changes; they resync after recovery.
- **TLS**: never expose a plaintext control plane to the internet; a reverse proxy must pass client information correctly and restrict sources.
- **Data protection**: `--data-dir` holds registration data and policies; back it up as sensitive data and restrict file permissions.
- More details: [Security & ACL](../05-security-and-reference/security-and-acl.md).

---

**Previous:** [Self-hosted blind relay](self-hosted-relay.md) · **Back:** [Docs home](../README.md) · **Next:** [Services & upgrade](services-and-upgrade.md)