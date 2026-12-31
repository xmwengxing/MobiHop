# Docker & NAS

## When to use this

You want to run an always-on MobiHop node on a Synology, QNAP, fnOS, Unraid, or TrueNAS SCALE NAS (or a Linux server) using a container or the Synology DSM root package, and manage it from a browser.

## Prerequisites

- Container option: the host supports Docker / Compose (or the NAS vendor's Container Manager / Container Station) on `linux/amd64`, `linux/arm64`, or `linux/arm/v7`.
- Synology DSM root package option: DSM 7.x, SSH access, root privileges, and `/dev/net/tun`; Docker is not required. See "Synology DSM root package" below.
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

- **Synology DSM 7.x**: install Container Manager, import the tarball over SSH and `docker tag` it, then create a project using the existing `docker-compose.yml`. Low-end armv7 models without Container Manager should use the DSM root package; see "Synology DSM root package" below for the full procedure.
- **QNAP**: import the tarball in Container Station, create an application, and paste the Compose YAML.
- **fnOS**: Docker → Compose → New project, paste the Compose file, and open `http://<nas-ip>:19900/` once healthy.
- **Unraid**: create a new Stack in Compose Manager, paste the Compose file, and start it.
- **TrueNAS SCALE**: Apps → Custom App / Install via YAML with the Compose file. If named volumes are rejected, switch to host dataset paths.

See the Docker Compose file under `deploy/` for container settings.

## Synology DSM root package

Synology DSM 7.x requires unsigned third-party `.spk` packages to run as a non-root package account, while MobiHop needs root to create the TUN device, configure routes, and manage firewall rules. On models without Container Manager (often low-end armv7 models), install the root `tar.gz` package instead. Packages are architecture-specific (`armv7` / `arm64` / `amd64`); make sure the package matches the DSM model architecture.

### Installation

1. Download `MobiHop-<version>-dsm-<arch>.tar.gz` and the checksum file from the release page, then verify the SHA-256 over SSH.
2. Upload the archive to a directory with enough space on the NAS (File Station or `scp`), extract it, and run the installer:

   ```sh
   tar xzf MobiHop-<version>-dsm-<arch>.tar.gz
   cd MobiHop-<version>-dsm-<arch>
   sudo sh install.sh
   ```

   `/tmp` on DSM may be mounted `noexec`; do not run the packaged binary directly from `/tmp`. `install.sh` installs the program to `/volume1/mobihop/`; the extracted directory is only used to run the scripts.
3. The installer registers `/usr/local/etc/rc.d/mobihop.sh` and starts the service. A fresh install creates an unconfigured default `node.toml`; an existing `node.toml` is preserved.

Default paths after installation:

| Item | Path / address |
| --- | --- |
| Binary | `/volume1/mobihop/bin/mobihop`, linked as `/usr/local/bin/mobihop` |
| Config | `/volume1/mobihop/node.toml` (0600) |
| Data directory | `/volume1/mobihop/data/` (identity keys, `mhop-rpc.token`, logs, etc.) |
| Service script | `/usr/local/etc/rc.d/mobihop.sh` |
| Web console | `http://<nas-ip>:19900/` |
| Control API token | `/volume1/mobihop/data/mhop-rpc.token` |

Service control, upgrade, and removal:

```sh
sudo sh /usr/local/etc/rc.d/mobihop.sh status
sudo sh /usr/local/etc/rc.d/mobihop.sh restart

# Upgrade: extract the new package and run install.sh again; node.toml and data/ are preserved
sudo sh install.sh

# Uninstall: keeps config and data by default; --purge also removes them
sudo sh uninstall.sh
sudo sh uninstall.sh --purge
```

> The rc.d script only starts MobiHop once at boot; it does not automatically restart the process after a crash. Run `start` manually or configure external monitoring if needed.

### Network configuration

After installation the node is not joined to a network. Configure it in either of two ways:

- **Web console (recommended)**: open `http://<nas-ip>:19900/`, use `/volume1/mobihop/data/mhop-rpc.token` as the Bearer token, and create or join a network in the UI. The console writes the configuration back and restarts the node. Do not expose port 19900 to the internet; restrict sources with the DSM firewall if needed.
- **Edit the config file**: edit `/volume1/mobihop/node.toml` as root, then run `sudo sh /usr/local/etc/rc.d/mobihop.sh restart`.

Keep these fields consistent across nodes in the same network:

- `network_name` and `psk`: all nodes must use the same values; never commit a real PSK to a repository or paste it into public chats.
- `virtual_ipv4`: a unique virtual IPv4/CIDR for the NAS in this network; it must not collide with another node.
- `mtu`: match the other nodes (DSM recommends `1380`; a network-wide value such as `1384` also works if configured consistently).
- `listen = "0.0.0.0:52018"`, `interface_name = "mobihop0"`; `tcp_listen_enabled = true` is the default and TCP listens on the same `52018` port (you can also set `tcp_listen = "0.0.0.0:52018"` explicitly).
- `local_api_listen = "0.0.0.0:19900"`: lets browsers on the LAN reach the console; only allow trusted sources.

Example (replace values with the actual network parameters):

```toml
network_name = "my-mesh"
psk = "change-me"
listen = "0.0.0.0:52018"
virtual_ipv4 = "10.77.0.10/24"
interface_name = "mobihop0"
data_dir = "/volume1/mobihop/data"
mtu = 1380
local_api_listen = "0.0.0.0:19900"
tcp_listen = "0.0.0.0:52018"
tcp_listen_enabled = true
```

You need at least one reachable rendezvous point:

- **Use the NAS as a Seed / TCP endpoint**: add the NAS address and node ID on the other peers:

  ```toml
  [[seeds]]
  addr = "<nas-reachable-ip-or-host>:52018"
  node_id = "<nas-node-id>"
  tcp = true
  ```

  `addr` must be an address the peer can actually reach (LAN, public, or Tailscale/VPN address). Get `node_id` on the NAS with `sudo mobihop status --data-dir /volume1/mobihop/data`. When Tailscale on DSM only passes TCP, prefer this TCP Seed method; the NAS itself does not need a `[[seeds]]` entry in this case. If UDP is reachable in both directions, omit `tcp = true` to use the default UDP transport.

- **WSS fallback (when direct UDP/TCP is restricted)**: enable `[[ws_listen]]` on the NAS. Provide your own certificate and private key (self-signed is fine; keep the private key at mode 0600):

  ```toml
  # Top-level timeout keys must appear before any table header ([edge] / [[ws_listen]])
  ws_auth_timeout_ms = 20000
  ws_ping_interval_ms = 10000
  ws_ping_timeout_ms = 40000
  liveness_timeout_ms = 30000

  [[ws_listen]]
  addr = "0.0.0.0:8443"
  cert = "/volume1/mobihop/tls/nas.crt"
  key = "/volume1/mobihop/tls/nas.key"
  ```

  On the other peers, configure a `ws_only` Seed and pin the leaf certificate's DER SHA-256 fingerprint:

  ```toml
  [[seeds]]
  addr = "<nas-reachable-ip-or-host>:52018"
  node_id = "<nas-node-id>"
  ws = "wss://nas.example.internal:8443/mesh"
  ws_only = true
  ws_fingerprint = "sha256:<leaf-cert-der-sha256>"
  # If the hostname does not resolve, point at the actual TCP address:
  # ws_connect_ip = "<nas-reachable-ip>"
  ```

  Compute the fingerprint with `sudo openssl x509 -in /volume1/mobihop/tls/nas.crt -outform der | sha256sum`. Use a dotted hostname in the `wss://` URL, not a bare IP or single-label hostname; use `ws_connect_ip` when the hostname does not resolve. On high-latency or lossy links, increase `ws_auth_timeout_ms` and `liveness_timeout_ms` on both sides.

- **Edge room (optional)**: keep the existing `[edge]` section if you want the cloud edge relay. If you already have a working TCP/WSS Seed direct link and the edge-room link competes with it, remove the entire `[edge]` section to disable the edge room.

After editing, restart the service and verify from another node:

```sh
# On the NAS: inspect node ID, virtual IP, traffic, and peer links
sudo mobihop status --data-dir /volume1/mobihop/data
sudo mobihop peers --data-dir /volume1/mobihop/data

# On another node (replace with the NAS virtual IP)
ping <nas-virtual-ip>
```

If the link reconnects and bidirectional `ping` succeeds after a service restart, the configuration is persisted. For troubleshooting, check `/volume1/mobihop/data/mobihop.log` and verify `/dev/net/tun` exists and that the DSM firewall allows `52018` (TCP/UDP) or `8443` (WSS).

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