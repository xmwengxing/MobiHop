# Wake-on-LAN

## When to use this

You want to wake a home or office computer or NAS remotely, but the target is powered off and has no online MobiHop node. You need an always-on device on the same LAN to send the magic packet.

## Prerequisites

- The target and the helper device (a MobiHop node) must be in the **same LAN / broadcast domain**; being reachable over MobiHop routing is not enough.
- The target needs a **wired NIC** (Wi-Fi wake-up is experimental and not guaranteed); enable Wake on Magic Packet in BIOS/UEFI and NIC power management.
- The helper must stay powered on and plugged in—prefer a NAS, mini PC, or always-on desktop, not a laptop that sleeps.

## Steps

1. **Open settings**: in the full WebUI sidebar go to **Service & system → Settings** and find the Wake-on-LAN section (`#settings-wol`).
2. **Prepare the target**: enable Wake on LAN / Power On by PCI-E in BIOS/UEFI, allow magic-packet wake in the OS NIC advanced properties and power management, and disable Windows Fast Startup so the NIC is not powered down.
3. **Configure the helper**: on the always-on MobiHop node, allow **Act as Wake-on-LAN helper** and pick a send interface (auto-select a wired interface on the same subnet, or choose one).
4. **Register the target**: add a name, MAC address, and helper device. The page stores only authorization hashes, not plaintext wake credentials.
5. **Test**: shut the target down normally, click wake in the WebUI, and watch its state. The magic packet is sent only while the helper is online.

![Wake-on-LAN settings](../../../assets/screenshots/en/23-settings-wol.webp)

## Expected result and verification

- The page shows the helper online and the target registered.
- After clicking wake, the target NIC lights up or the machine boots; attempt history appears in logs.
- If it fails, confirm the helper and target share a broadcast domain, then check the MAC, NIC settings, and Fast Startup.

## Troubleshooting and security notes

- **Helper offline or on another subnet**: magic packets cannot cross routers here; place the helper in the target LAN.
- **Packet received but no boot**: check BIOS/UEFI power policy and Windows Fast Startup; some boards need ErP handling or deeper sleep disabled.
- Wake-on-LAN itself has no end-to-end identity authentication. Protection comes from helper admission and local control API authorization—never expose the control token to untrusted networks.
- See [Compatibility](../05-security-and-reference/compatibility.md) for platform notes.

---

**Previous:** [Diagnostics & tuning](optimize-and-doctor.md) · **Back:** [Docs home](../README.md) · **Next:** [Agent hub](../03-agents-and-plugins/agent-hub.md)