# Remote Desktop plugin

## When to use this

You want remote desktop sessions or remote input between devices in the mesh without exposing extra public ports. The official bundled plugin `com.mobihop.remote-desktop` (Remote Desktop) keeps the session runtime, UI, and host permissions inside the plugin sandbox.

## Prerequisites

- Target and initiating devices are in the same MobiHop network and can ping each other.
- A full desktop build with the official bundled **Remote Desktop** plugin (example version `0.11.70`) enabled. The minimal Docker image does not bundle plugins.
- You have reviewed and accepted the permission prompt (typically `native_rpc`, `network_read`, `device_read`) and confirmed the target is attended or authorized.

## Steps

1. Open **Plugins → Get plugins** and click **Install** on the **Remote Desktop** card.
2. Review permissions in the dialog and confirm enablement. Turn on load-at-startup only if you want it available after restarts.
3. Return to **Installed** and click **Open UI**. It runs in a host-controlled iframe and reaches capabilities through the control plane.
4. Choose an online peer in the UI and start a desktop / input session; the peer may need to confirm the first connection.
5. Close the session when done and disable the plugin if not needed. The audit tab records plugin lifecycle events.

![Plugin center (Installed tab)](../../../assets/screenshots/en/16-plugins-installed.webp)

## Expected result and verification

- The plugin is enabled, its UI opens, and online peers are listed.
- After the peer accepts, video and input work; disconnecting closes the session.
- Disabling the plugin closes the UI and immediately invalidates related host API calls.

## Settings page vs. in-session controls

- The plugin **Settings** page owns host startup options: initial quality preset, listening port, direct-control/auth mode, assist/power switches, prevent-sleep, multi-viewer read-only observers, allowing a controller to temporarily change this machine's resolution, Away Mode, privacy screensaver image, authorized read-only shared folders (one `name=absolute-path@deviceIP[,deviceIP]` per line), ZakoDisplay mode, and the DSU/Cemuhook port. Port, DSU/Cemuhook and the multi-view/resolution-follow/Away Mode/privacy-image/shared-folder/ZakoDisplay changes require restarting the host.
- Per-session controls live in the native viewer menu or browser viewer panel: HDR10/YUV 4:4:4 and codec negotiation, audio and remote microphone, clipboard sync/paste, shared-folder browsing and downloads, privacy protection modes, resolution-change requests and power actions.

## Troubleshooting and security notes

- **Sensitive capability**: remote desktop controls another machine. Connect only to trusted devices, respect the owner's authorization, and do not save session credentials on shared machines.
- **Platform boundaries**: the plugin depends on CEF / session runtimes and platform capabilities; Linux and macOS support may differ. Check [Compatibility](../05-security-and-reference/compatibility.md) and the options shown in the UI.
- **Plugin permissions are separate**: even when the network is reachable, the UI cannot open unless the plugin is enabled and authorized.
- Developers: see [Plugin authoring](plugin-authoring.md).

---

**Previous:** [Relay Deploy plugin](plugin-relay-deploy.md) · **Back:** [Docs home](../README.md) · **Next:** [Plugin authoring](plugin-authoring.md)