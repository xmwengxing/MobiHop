# Installation

## When to use this

You are installing a MobiHop node on Windows, Linux, macOS, Synology DSM, or a Docker host and want to confirm OS and permission prerequisites first.

## Prerequisites

- Supported systems: Windows 10/11 x64, mainstream Linux (including Ubuntu 24.04 / Debian-based), macOS, Synology DSM 7.x (root package or Container Manager), and Docker hosts.
- Creating the TUN interface requires administrator / root privileges. Linux needs `iproute2` (included in the container image) and `/dev/net/tun`.
- Windows needs `wintun.dll`; official installers bundle it, while source builds need it in the program directory or system path.
- You need at least one reachable point: a seed on the same LAN or with a public address, a UDP relay, or a WSS edge room.

## Steps

### Option A: Official installer (recommended for end users)

1. Download the package for your platform from the release page: Windows NSIS installer, Linux `deb`, macOS Universal `.app`/`.pkg`/`.dmg`, Synology DSM root package, or the Docker offline tarball.
2. Verify the package against `SHA256SUMS` or the installer checksum before installing.
3. Run the installer. Windows registers the service and tray app; on Linux you can register systemd with `mobihop service install`; on macOS drag the app to Applications.
4. Open the desktop Quick Panel or the full console in a browser and continue with "create or join a network".

### Option B: CLI / headless

- Once the npm CLI is published, run `npm install -g @mobihop/cli` for the global `mobihop` command. The package only wraps platform binaries and runs no install scripts.
- Or build from source: build the UI first with `cd ui && npm ci && npm run build`, then `cargo build --release -p mobihop`; the binary is `target/release/mobihop`.
- On Linux containers, use `deploy/docker-compose.node.yml` directly.

### Option C: Synology DSM root package / NAS and containers

Synology DSM 7.x has two options:

- Models with Container Manager: use the Docker offline image / Compose. See [Docker & NAS](../04-self-hosting-and-ops/docker-and-nas.md) for the container steps.
- Models without Container Manager (often low-end armv7 models): use the DSM root package. After logging in to the NAS over SSH, run:

  ```sh
  tar xzf MobiHop-<version>-dsm-<arch>.tar.gz
  cd MobiHop-<version>-dsm-<arch>
  sudo sh install.sh
  ```

  Then open `http://<nas-ip>:19900/` (the token is at `/volume1/mobihop/data/mhop-rpc.token`), or edit `/volume1/mobihop/node.toml` and run `sudo sh /usr/local/etc/rc.d/mobihop.sh restart`. See [Docker & NAS](../04-self-hosting-and-ops/docker-and-nas.md) for the full install steps, file paths, service control, and Seed/WSS network examples.

## Expected result and verification

```bash
mobihop --version
mobihop --help
```

Both commands should print the version and command list. Before the first start, verify TUN permissions (`ls -l /dev/net/tun` on Linux; `wintun.dll` next to the Windows binary).

## Troubleshooting and security notes

- **Never** commit `.local/`, private keys in `data_dir/`, `mhop-rpc.token`, or invite links containing the PSK to Git or paste them into public chats.
- Ports: the data plane defaults to `52018/udp`; the local console binds `127.0.0.1:19900` by default. With host networking in Docker, `19900/tcp` is reachable on every interface, so restrict it with a firewall.
- If startup complains about TUN or `mobihop0`, run as administrator / root, then check [Troubleshooting](../05-security-and-reference/troubleshooting.md).

---

**Previous:** [Introduction](introduction.md) · **Back:** [Docs home](../README.md) · **Next:** [Quick start · GUI](quickstart-gui.md)