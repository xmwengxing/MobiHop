# Docker & NAS

## When to use this

You want to run an always-on MobiHop node in a container on Synology, QNAP, fnOS, Unraid, TrueNAS SCALE, or a Linux server and manage it from a browser.

## Prerequisites

- The host supports Docker / Compose (or the NAS vendor's Container Manager / Container Station) on `linux/amd64`, `linux/arm64`, or `linux/arm/v7`.
- The container needs `network_mode: host`, the `NET_ADMIN` capability, and `/dev/net/tun`, so the node can create `mobihop0` and routes directly in the host network namespace.
- Under host networking, `19900/tcp` is visible on every interface. Use it only on a trusted LAN or restrict sources with the host firewall; the control API always requires a Bearer token.

## Get an image

Prefer the offline tarball (no internet needed):

```sh
docker load -i MobiHop-0.2.0-docker-amd64.tar   # use arm64 / armv7 tarball for those architectures
docker tag mobihop/node:0.2.0-amd64 mobihop/node:0.2.0
```

On Linux / macOS / Git Bash you can also run `bash tools/build-docker.sh --platforms linux/amd64` to build locally and emit an offline tarball plus `SHA256SUMS.txt`. The image is a **CLI-only minimal build**: data plane, `mobihop` CLI, and built-in web console. It does **not** include the tray app, bundled plugins, or agent executors.

## Start with Compose

Copy `deploy/docker-compose.node.yml` into the NAS project directory as `docker-compose.yml`, then:

```sh
cd /path/to/mobihop
docker compose up -d
```

The template uses `restart: unless-stopped`, host networking, `/dev/net/tun`, `NET_ADMIN`, and named volumes `mobihop-etc` (`/etc/mobihop`) and `mobihop-data` (`/var/lib/mobihop`). On first start, the unconfigured `node.toml.default` is copied to `/etc/mobihop/node.toml` (0600).

After start:

1. `docker ps` shows `healthy` (usually 10–20 seconds after first start).
2. Read the control API token: `docker exec mobihop cat /var/lib/mobihop/mhop-rpc.token`.
3. Open `http://<host-ip>:19900/` and create or join a network in the web console, same as desktop.
4. Troubleshoot with `docker logs --tail 100 mobihop` and `docker exec mobihop mobihop status --data-dir /var/lib/mobihop`. The image includes `ip`, `iptables`, `nft`, and `ping`.

For an Exit Node or subnet gateway, enable and persist `net.ipv4.ip_forward=1` on the host first. Only if a NAS kernel/AppArmor blocks nftables/iptables with `NET_ADMIN` should you consider `privileged: true`—that grants broad host capabilities, so trust the image and understand the impact.

## Shortest path per NAS

- **Synology DSM 7.x**: install Container Manager, import the tarball over SSH and `docker tag` it, then create a project using the existing `docker-compose.yml`. Low-end armv7 models without Container Manager should use the DSM root package.
- **QNAP**: import the tarball in Container Station, create an application, and paste the Compose YAML.
- **fnOS**: Docker → Compose → New project, paste the Compose file, and open `http://<nas-ip>:19900/` once healthy.
- **Unraid**: create a new Stack in Compose Manager, paste the Compose file, and start it.
- **TrueNAS SCALE**: Apps → Custom App / Install via YAML with the Compose file. If named volumes are rejected, switch to host dataset paths.

See the Docker Compose file under `deploy/` for container settings.

## Upgrade, backup, and removal

```sh
# Upgrade: load and tag the new tarball, then recreate the container; named volumes persist
docker compose up -d

# Stop and remove the container (named volumes persist)
docker compose down
# Remove named volumes too (deletes identity keys and config—use with care)
docker compose down -v
```

Stop gracefully with SIGTERM (`docker stop -t 10 mobihop`); the node unregisters, removes `mobihop0`, routes, and rules. Do not `SIGKILL` it.

## Expected result and verification

- The container is `healthy`, `mobihop0` exists on the host, and `http://<host-ip>:19900/` opens.
- After creating or joining a network, another node can ping the container's virtual IP.
- After upgrade, config, identity, and token in named volumes remain intact.

## Troubleshooting and security notes

- **Real NAS devices are not all verified**: records show full validation on amd64, while arm64/armv7 focused on build and startup. Trial on a real NAS with a rollback plan.
- **No plugins or agents in the container**: use the desktop or full installer for those capabilities.
- **Do not expose the console**: under host networking, 19900 is open on all interfaces. Restrict sources with a firewall and protect the token and data volumes.

---

**Previous:** [Services & upgrade](services-and-upgrade.md) · **Back:** [Docs home](../README.md) · **Next:** [Performance tuning](performance-tuning.md)