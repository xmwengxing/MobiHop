# Settings & i18n

## When to use this

You want to switch the interface language or dark/light theme, manage the local access token and API address, check version info, or confirm bilingual UI and documentation screenshots stay consistent.

## Prerequisites

- The full WebUI or Quick Panel is open; changing the token or local API address may require reloading.
- These settings only affect the local console connection, not network encryption or peer configuration.

## System settings (`#settings-access`)

**Settings → System settings** holds UI preferences and local connection settings:

- **Language**: Simplified Chinese (`zh-CN`) and English (`en-US`). Switching applies immediately and persists in browser `localStorage` under `mhop.locale`. First visit follows system language; unsupported languages fall back to English.
- **Theme**: dark / light saved under `mhop.theme` (system-follow is offered where available).
- **Local API address and access token**: configured automatically in the desktop app; for browser access to local or remote nodes, enter `http://127.0.0.1:19900` and the contents of `data_dir/mhop-rpc.token`. The token grants control—avoid storing it in shared browser profiles.
- **Version & about (`#settings-about`)**: UI and node versions plus update check entry.

![System settings](../../../assets/screenshots/en/29-settings-access.webp)

## Wake-on-LAN settings

**Settings → Wake-on-LAN** (`#settings-wol`) is a separate WoL area with the helper switch, send interface, and target registry. See [Wake-on-LAN](../02-core-features/wake-on-lan.md) for steps.

## Demo mode (Mock) and internationalization

- Run `localStorage.setItem('mhop.mock', '1')` in the console and reload to view the UI without a real backend (a demo-data badge is shown). Mock mode never connects to a real network, installs plugins, or fakes trust.
- The desktop tray, Quick Panel, and full WebUI share one i18n dictionary (`ui/src/i18n/`). `npm run test:i18n` verifies 100% key-set, placeholder, and non-empty parity between Chinese and English.
- The documentation site is a 1:1 Chinese/English mirror. Screenshots are regenerated in the matching language and theme so they do not go stale after UI changes.

## Expected result and verification

- After switching language, navigation, buttons, empty states, and error messages all switch without a reload.
- After switching theme, all pages (including dialogs and Plugin center) stay consistent with no obvious low-contrast text.
- No missing i18n keys appear as raw keys in the UI or browser console.

## Troubleshooting and security notes

- **Browser cannot reach the local API**: confirm the node runs and `local_api_listen` matches your URL; with host-networked containers use the host IP, not `127.0.0.1`.
- **Token invalid**: reinstall or a new data directory generates a new token; read `data_dir/mhop-rpc.token` again and update.
- **Never expose tokens in screenshots or docs**: mask the token field before sharing a settings screenshot; real docs screenshots contain no real token.
- For i18n keys and theme audit details, see [Compatibility](compatibility.md).

---

**Previous:** [Logs & diagnostics](diagnostics-logs.md) · **Back:** [Docs home](../README.md) · **Next:** [CLI reference](cli-reference.md)