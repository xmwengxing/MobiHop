# Quick start · GUI

## When to use this

You have installed MobiHop and want to create your first encrypted virtual network between two machines using the Quick Panel or the full WebUI, without writing configuration or generating a PSK by hand.

## Prerequisites

- MobiHop is installed and can start on both machines; it is fine if the node is not in a network yet.
- You can open the Quick Panel (tray menu or `http://127.0.0.1:19900/gui`) or the full console (`http://127.0.0.1:19900/`).
- For NAT-to-NAT connections with no public endpoint on either side, prepare a relay first (self-hosted UDP relay or Cloudflare blind relay). A seed is enough on the same LAN.

## Steps

1. **Create on machine A**: open Overview and click **Create network** in the onboarding card. Enter a profile display name and click **Create and start**. The node generates the network identity, join credential, and virtual address.
2. **Invite from A**: on the same page click **Invite device** → **Generate invite link** → **Generate**. The default lifetime is 2 hours; enter hours or leave blank for no expiry. Copy the link or show the QR code as needed.
3. **Join on machine B**: open Overview and click **Join network**, paste the invite link, and confirm. If already in a network, use Network management → Join network. If the virtual address changed, click **Restart to apply**.
4. **Verify**: run `ping` against the other virtual IP from both machines. Seeing the peer in the topology is auxiliary evidence and does not replace bidirectional `ping`.
5. **End temporary help**: when done, B clicks **End temporary session** under Network management → Invites & temporary sessions; A can click **Disconnect this device** to block it locally.

![Quick Panel overview (English UI, 460×760 quick console)](../../../assets/screenshots/en/26-gui-overview.webp)

The Quick Panel is for status, pausing traffic, creating or switching networks, and opening the full console. More controls live in the WebUI sidebar:

![Web console overview and topology (dark theme)](../../../assets/screenshots/en/01-overview-topology.webp)

## Expected result and verification

- Overview shows the active network, local virtual IP, and listen ports.
- The topology shows the peer and labels the path direct or relayed.
- Bidirectional `ping` to the peer's virtual IP succeeds.

## Troubleshooting and security notes

- **An invite link is a join credential**: it contains the network PSK. Share it only over an end-to-end encrypted channel; never post it publicly or commit it.
- **Disconnecting is not cryptographic revocation**: the PSK is shared by the whole network. To permanently invalidate an old member, use **Rotate network key**; every device must then rejoin with a new invite. See [Network management](../02-core-features/network-management.md).
- Prefer scripts? See [Quick start · CLI](quickstart-cli.md).
- Without a real node, you can open the console with demo mode (`mhop.mock=1`) to explore the UI; demo data never touches a real network.

---

**Previous:** [Installation](installation.md) · **Back:** [Docs home](../README.md) · **Next:** [Quick start · CLI](quickstart-cli.md)