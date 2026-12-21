# Services & upgrade

## When to use this

You want MobiHop to run in the background, start at boot, restart on failure, and follow the signed update manifest verification and rollback flow.

## Prerequisites

- MobiHop and a node config are installed; service installation requires administrator / root.
- Linux uses systemd; Windows uses SCM; Synology DSM 7.x uses the rc.d script from the root package.
- The update manifest `mobihop-update.json` must be signed by the release private key. Back up configuration and data before upgrading.

## Service state and processes

In the full WebUI, **Service & system → Service & processes** (`#service-process`) shows the node process, control API, service registration, and system integration (`#service-registration` and `#service-system` show registration details and the system environment). The page allows supported start/stop and repair actions, but changing service registration usually needs administrator privileges.

![Service and processes](../../../assets/screenshots/en/22-service-process.webp)

Common commands:

```bash
mobihop service status
sudo mobihop service install
sudo mobihop service uninstall
```

On Linux, uninstalling the service keeps node configuration and data by default. On Windows, uninstall stops the service before removing registration.

## Signed update manifest

The manifest lists the version, per-platform artifact URL, and checksums, signed by the release key. Client flow:

1. Release side generates and signs the manifest (private key is a 32-byte hex value; `@file` can point to a key file).
2. Client verifies the signature and, optionally, local artifact hashes.
3. Apply upgrade: verify → backup → replace → restart service → health check; roll back automatically on failure.
4. Manual rollback only needs the version/history backup, not old code.

```bash
# Verify manifest signature (--pubkey is the 32-byte hex release public key or @keyfile)
mobihop update verify --manifest mobihop-update.json --pubkey @publisher.pub
# Apply upgrade: verify → backup → replace → restart service → health check → rollback on failure
sudo mobihop update apply --manifest mobihop-update.json --pubkey @publisher.pub \
  --artifact MobiHop-0.2.1-linux-amd64.deb --restart-service
# Manual rollback to <target>.prev
sudo mobihop update rollback
```

> Remote upgrade replaces a running binary and restarts a service; review the update manifest and test on a non-production node first.

## Expected result and verification

- `mobihop service status` reports the service registered and running; after a reboot the node recovers automatically.
- After upgrade, `mobihop --version` matches the target and the health check passes; on failure the old version is restored.
- Service logs show upgrade/rollback steps and do not silently overwrite user configuration.

## Troubleshooting and security notes

- **Service fails to start**: check data-directory permissions, `node.toml` syntax, and TUN privileges; on Windows check Event Viewer or wrapper output.
- **Back up first**: at minimum back up `node.toml`, identity keys, and `data_dir/`. Never store private keys and tokens in public backups.
- **Do not put the manifest signing key on nodes**: nodes only need the release public key to verify signatures.
- For troubleshooting, see [Diagnostics & logs](../05-security-and-reference/diagnostics-logs.md) and [Troubleshooting](../05-security-and-reference/troubleshooting.md).

---

**Previous:** [Self-hosted control plane](self-hosted-control.md) · **Back:** [Docs home](../README.md) · **Next:** [Docker & NAS](docker-and-nas.md)