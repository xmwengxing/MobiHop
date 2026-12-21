# File Transfer plugin

## When to use this

You need to move files or directories between two devices in the mesh without opening SSH, a cloud drive, or a shared folder. The official bundled plugin `com.mobihop.file-transfer` (File Transfer) provides a local file-transfer UI and governed host APIs.

## Prerequisites

- A full installer that bundles the plugin (version shown in Plugin center; example `0.6.2`). Local development builds need the bundled staging script first.
- Its signing public key is trusted on this machine (once officially published, install from the index or npm as described in [Plugin marketplace](plugin-marketplace.md)).
- The target device is online in the mesh and the receiving directory has been reviewed by the user.

## Steps

1. Open **Plugins → Get plugins**, find **File Transfer** under bundled plugins, and click **Install**.
2. In the permission review dialog, check requested permissions (for example `native_rpc`, `network_read`, `device_read`) and enable it. Turn on load-at-startup in the same dialog if desired.
3. Go to **Installed** and click **Open UI**. The plugin runs in a sandboxed iframe; all host calls are proxied through the control plane.
4. Choose local files or a directory, pick the target device and session, and start the transfer. Progress and results appear in the plugin UI and plugin events.
5. Disable or remove it from **Installed** when no longer needed.

![Plugin center (plugin entry)](../../../assets/screenshots/en/16-plugins-installed.webp)

## Permissions and security boundaries

- The plugin can access only ports and host APIs allowed by its declared permissions. Upload directories reject path traversal and backslashes, keeping paths relative to the package root.
- Transfers use the existing end-to-end encrypted sessions; relays forward ciphertext only.
- Do not enable it before reviewing permissions, and do not post local paths or session details from the plugin UI to public channels.

## Expected result and verification

- The plugin appears under Installed and is enabled; opening its UI does not ask for authorization again.
- Send a small file and confirm it arrives in the target directory with the same size and hash.
- Disabling the plugin closes the UI and rejects in-flight host calls.

## Troubleshooting and security notes

- **Buttons disabled**: check whether the plugin is disabled, signing trust is missing, or the permission dialog is still unconfirmed.
- **Unavailable in Docker / Mock**: the minimal container image has no bundled plugins, and Mock mode does not fake iframes or install results.
- **Development**: use the repository plugin templates and mock-host tests; see [Plugin authoring](plugin-authoring.md).

---

**Previous:** [Plugin marketplace](plugin-marketplace.md) · **Back:** [Docs home](../README.md) · **Next:** [Relay Deploy plugin](plugin-relay-deploy.md)