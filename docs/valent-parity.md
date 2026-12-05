# Valent compared with GSConnect

The owner chose [Valent](https://github.com/andyholmes/valent) over
GSConnect for phone integration ([extension ports](extension-ports.md#valent-tuna-extension)).
If Valent lacks something a daily driver needs, Tuna forks it
(`tuna-os/valent`), builds the feature there, and upstreams it. Small gaps
that Valent's maintainer is already working on are tracked, not forked.

**Sources.** Checked 2026-12-05 against:

- GSConnect v74: plugin schemas `org.gnome.Shell.Extensions.GSConnect.Plugin.*`,
  `src/service/plugins/` and `nautilus-gsconnect.py`;
- Valent's latest release, v1.0.0.alpha.49 (2025-11-17), and its main
  branch at `df82168b` (2026-03-14): `src/plugins/*`, and the action
  tables in each plugin;
- gnome-shell-extension-valent (`src/status.js`, `notification.js`);
- Valent's issue tracker.

**Key.**

- ✓ means it works as GSConnect's does.
- *partial* means it works with a limit, which the notes give.
- ✗ means it is missing.
- "Tuna" is the state under Tuna Desktop with the Valent tile: Valent as a
  Flatpak, Tuna's shell, compositor and portals.

## Device features (KDE Connect plugins)

| Capability | GSConnect | Valent (alpha.49 / main) | Under Tuna | Notes |
|---|---|---|---|---|
| Battery, both ways | ✓ | ✓ `battery` | ✓ | The tile shows the level, the charging state and the GNOME battery icon |
| Clipboard sync | ✓ (its shell extension's clipboard service) | *partial*: GNOME's adapter uses Mutter's private `org.gnome.Mutter.RemoteDesktop` clipboard; the GDK adapter needs focus | ✗ | Tuna lets only the portal backend open RemoteDesktop sessions (security model), so Valent's Mutter adapter is refused. Upstream #624 ("Clipboard adapter for Wayland environments") is open. **Fork item:** a portal `Clipboard` + `RemoteDesktop` adapter, with consent |
| Contacts | ✓ | ✓ `contacts`, `eds` | ✓ | |
| Find my phone (ring the phone; ring this computer) | ✓ | ✓ `findmyphone` | ✓ | On the tile: Ring |
| Phone as touchpad and keyboard (mousepad) | ✓ | ✓ `mousepad`, input through `xdp` (RemoteDesktop portal, libei) | *partial* | Works through Tuna's RemoteDesktop portal with its consent dialog. Not yet tested on hardware |
| This computer typing on the phone | ✓ | ✓ (Valent's remote input window) | ✓ | |
| Media control (MPRIS), both ways | ✓ | ✓ `mpris`, media window | ✓ | |
| Phone notifications on this computer | ✓, with replies | ✓, with replies (`notification.reply`) | *partial* | Valent posts them as GApplication notifications. Tuna's shell serves `org.freedesktop.Notifications` but not GNOME's `org.gtk.Notifications`, so Flatpak notifications depend on the portal backend's route. This is next in this work: mirroring through Tuna's notification centre |
| This computer's notifications on the phone | ✓ | ✓ `fdo`, which watches `org.freedesktop.Notifications` | *partial* | Depends on Valent seeing the shell's notifications on the bus. Not yet verified under Tuna |
| Ping | ✓ | ✓ `ping` | ✓ | On the tile |
| Presenter (phone as remote) | ✓ | ✓ `presenter` | ✓ | |
| Run commands | ✓ | ✓ `runcommand` | ✓ | |
| Browse the phone (SFTP) | ✓ | ✓ `sftp` | ✓ | On the tile: Browse Files |
| Share files, text and links | ✓ | ✓ `share` | ✓ | On the tile: Send Files… opens Valent's share dialog |
| SMS and conversations, read and send | ✓ | ✓ `sms`, messages window | ✓ | On the tile: Messages |
| System volume from the phone | ✓ (Gvc) | ✓ `systemvolume`, `pulseaudio`/`pipewire` | ✓ | |
| Telephony: lower or mute volume and pause media on calls; mute the call | ✓ | ✓ `telephony` (`ringing-volume`, `talking-pause`, `mute-call`) | ✓ | |
| Phone signal and network (connectivity report) | ✗ | ✓ `connectivity_report` | ✓ | Valent is ahead |
| Bluetooth transport | ✓ | ✓ `bluez` | ✓ | |

## Desktop integration

| Capability | GSConnect | Valent | Under Tuna | Notes |
|---|---|---|---|---|
| Quick Settings tile | ✓: devices with battery, plus each device's actions | *partial*: Valent's own extension lists connected devices and opens their pages | ✓ | Tuna's tile follows GSConnect's: per-device Ring, Send Files…, Share Clipboard, Messages, Browse Files and Ping, plus Pair New Device… and Valent Settings |
| Files "Send to device" | ✓ (`nautilus-gsconnect.py`) | ✗ (no Nautilus extension; Valent takes files through `Open`) | ✗ | **Fork item:** a Nautilus extension calling Valent's `share.uris` on a chosen device |
| Per-device top-bar indicators | ✓ (`show-indicators`) | ✗ | ✗ | Possible later with `add-panel-menu` |
| Keyboard shortcuts for device actions | ✓ | ✗ | ✗ | Low priority |
| Pairing UX | Preferences window, plus a notification to accept | Main window, plus a notification to accept | ✓ | The tile's Pair New Device… opens it |
| An external preferences action | ✓ (`preferences`) | ✗ (only `window`) | *partial* | Valent Settings opens the main window. **Upstream proposal:** an `app.preferences` action |
| Start at login and stay in the background | ✓ (shell extension) | ✓ (Background portal, `xdp`) | to verify | Routed through Tuna's portal backends (`gnome;gtk`). The Ohio e2e checks it |
| Import a GSConnect pairing | n/a | ✗ | ✗ | Re-pair once ([migration](extension-ports.md#valent-tuna-extension)). A possible fork item: import GSConnect's identity certificate and paired devices |

## What Tuna does about the gaps

| Gap | Plan |
|---|---|
| Clipboard sync on Tuna | Fork: a portal Clipboard adapter in `tuna-os/valent`, upstreamed against #624 |
| Files "Send to device" | Fork: a Nautilus extension, upstreamed as a feature request |
| Phone notifications reaching Tuna's notification centre | Tuna-side: serve GTK notifications from the shell (follow-up in tuna-desktop), then verify Valent's reply action |
| External preferences action | Upstream issue (small) |
| GSConnect pairing import | Fork item, low priority: a one-time re-pair is documented |
