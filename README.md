# GShare

[![CI](https://github.com/ihpled/gshare/actions/workflows/ci.yml/badge.svg)](https://github.com/ihpled/gshare/actions/workflows/ci.yml)
[![Release](https://github.com/ihpled/gshare/actions/workflows/release.yml/badge.svg)](https://github.com/ihpled/gshare/actions/workflows/release.yml)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)

**GShare** is a native **GNOME Quick Share** application written in **Rust** (GTK4 + Libadwaita) for fast, bidirectional file, link, and text sharing between Linux desktops and Android devices — engineered from the ground up to be **100% Mouse-Safe** for Bluetooth Low Energy peripherals.

---

## Why "Mouse-Safe"?

Existing Linux Quick Share clients often keep BlueZ `Adapter1.StartDiscovery()` running continuously in the background, which degrades Bluetooth radio time-sharing and causes BLE mice (such as the **Logitech MX Anywhere 3S**) to stutter or fail to reconnect after suspend/resume.

GShare enforces strict Bluetooth invariants:
- **Zero background `StartDiscovery`**: receiver discoverability uses pure passive `LEAdvertisingManager1` (`0xFEF3` Quick Share beacon) + a BLE L2CAP CoC server.
- **Bounded on-demand scanning**: BLE scanning (`Transport="le"`) only runs when explicitly triggered via *Scan Bluetooth*, is capped at 15 seconds, and stops immediately before dialing or suspending.
- **Suspend/resume protection**: subscribes to `systemd-logind` `PrepareForSleep`, unregisters all BLE state before suspend, and waits a **4-second grace period** after wake so BLE mice and keyboards reconnect undisturbed first.

---

## Features

- **Bidirectional Quick Share (Android ↔ GNOME)**
  - Send and receive single or multiple files (tested up to 328 MB+ at **~42 MB/s**).
  - Send and receive **text, clipboard snippets, and URLs** (links open directly on Android; received text can be copied with one click).
  - Full UKEY2 + D2D (`SecureMessage`) encrypted handshake with 4-digit PIN verification.
- **Automatic High-Speed Bandwidth Upgrade (BWU)**
  - Discovers and connects over **BLE L2CAP CoC**, then automatically upgrades mid-session to:
    - **Wi-Fi LAN** (instant, zero Wi-Fi disruption when on the same network), or
    - **5 GHz Wi-Fi Hotspot** (connects to the phone's temporary WPA2 hotspot via user-owned `nmcli` profiles with **zero root/polkit prompts**, and automatically restores your previous Wi-Fi network when done).
- **Trusted Devices**
  - One-click **Always accept** on incoming transfers (in-app or right from the GNOME notification) to auto-accept future transfers from your own devices without manual PIN confirmation.
- **Native GNOME Integration**
  - **GTK4 / Libadwaita app (`gshare`)** with Drag & Drop, clipboard paste, live progress, and settings dialog.
  - **Interactive GNOME desktop notifications** (*Accept*, *Always accept*, *Reject*, *Open folder*, *Copy text*) even when the window is closed.
  - **GNOME Shell 45–51 Quick Settings extension** (`gshare@mcast.gnomext.com`) to toggle visibility (*Off*, *Visible 10 min*, *Always visible*) from the top-right panel.
  - **Nautilus (GNOME Files) extension** adding *"Send with Quick Share"* to the right-click context menu.
  - **`systemd --user` daemon (`gshared`)** exposing `org.gshare.Daemon` on the Session D-Bus + full **`gshare-cli`** command-line client.
- **Multilingual (i18n)**
  - Automatic locale detection (`LANGUAGE` / `LC_ALL` / `LC_MESSAGES` / `LANG`) with full translations for **English**, **Italian**, **German**, **French**, and **Spanish** across the app, notifications, GNOME Shell extension, Nautilus extension, and desktop entry.

---

## Architecture

```text
crates/
├── gshare-proto   # Quick Share & Nearby Connections wire protocol (UKEY2, D2D, BLE 0xFEF3, BWU)
├── gshare-i18n    # Compile-time-verified i18n catalog (en, it, de, fr, es)
├── gshare-daemon  # User daemon (`gshared`): mDNS, mouse-safe BLE + L2CAP, Wi-Fi BWU, D-Bus, notifications
├── gshare-app     # Native GTK4 + Libadwaita GUI (`gshare`)
└── gshare-cli     # Command-line client (`gshare-cli`)
extensions/
├── gnome-shell/gshare@mcast.gnomext.com  # GNOME Shell 45–51 Quick Settings companion (pure D-Bus client)
└── nautilus/gshare_nautilus.py        # Nautilus 4.1+ context-menu Python extension
data/              # SVG icons (app + symbolic), .desktop entry, systemd --user unit
scripts/           # Zero-root user installers (`install-user.sh`, `install-prebuilt.sh`)
```

---

## Requirements

### Runtime
- Linux with **GNOME 48–51** (Wayland or X11)
- `gtk4` (≥ 4.12), `libadwaita` (≥ 1.5), `bluez`, `NetworkManager` (`nmcli`)
- Optional: `nautilus-python` (for the Files context menu), `wl-clipboard` (`wl-copy`, for notification *Copy text* action on Wayland)

### Build from source
- **Rust** toolchain (`1.85+`, `edition = "2024"`)
- **Fedora:**
  ```bash
  sudo dnf install gtk4-devel libadwaita-devel dbus-devel pkgconf-pkg-config
  ```
- **Ubuntu 24.04+ / Debian:**
  ```bash
  sudo apt install libgtk-4-dev libadwaita-1-dev libdbus-1-dev pkg-config
  ```
- **Arch Linux:**
  ```bash
  sudo pacman -S gtk4 libadwaita dbus pkgconf
  ```

---

## Installation

### Option 1 — Pre-built Release (recommended)

Download the latest `gshare-v*-linux-x86_64.tar.gz` from [Releases](https://github.com/ihpled/gshare/releases), extract it, and run the zero-root user installer:

```bash
tar -xzf gshare-v*-linux-x86_64.tar.gz
cd gshare-v*-linux-x86_64
./install-prebuilt.sh
```

### Option 2 — Build from source

```bash
git clone https://github.com/ihpled/gshare.git
cd gshare
./scripts/install-user.sh
```

Both installers require **no root privileges** and install everything into `~/.local/`:
- Binaries in `~/.local/bin/{gshared,gshare,gshare-cli}`
- Icons & `.desktop` entry in `~/.local/share/`
- User daemon enabled via `systemctl --user enable --now gshared.service`
- GNOME Shell Quick Settings extension (`gshare@mcast.gnomext.com`) — log out and back in on Wayland for GNOME Shell to load it the first time
- Nautilus Python extension (`gshare_nautilus.py`)

### Firewall (Fedora / firewalld)

To allow high-speed **Wi-Fi LAN** transfers without falling back to Hotspot mode, ensure TCP port `9300` and `mdns` are open on your home zone:

```bash
sudo firewall-cmd --add-port=9300/tcp --add-service=mdns --permanent
sudo firewall-cmd --reload
```

---

## Usage

- **Receive from Android:** Set visibility to **Visible 10 min** (auto-turns off after 10 minutes) or **Always visible** from GShare or the GNOME Quick Settings panel, then share any file/image/text from your Android phone and tap your PC.
- **Send from GNOME:**
  - Right-click one or more files in **Files (Nautilus)** → **Send with Quick Share**, or open **GShare** and drag & drop files or paste text/URLs.
  - Open Quick Share's **Receive** tab on Android (discovered automatically over Wi-Fi LAN, or click **Scan Bluetooth** if on a different network).
- **CLI examples:**
  ```bash
  gshare-cli status
  gshare-cli visibility everyone_10m   # off | everyone_10m | everyone
  gshare-cli peers
  gshare-cli scan 15
  gshare-cli send <PEER_ID> ./photo.jpg
  gshare-cli send-text <PEER_ID> "https://www.gnome.org"
  gshare-cli trusted
  ```

---

## Contributing & Releases

- Run the test suite locally: `cargo test --workspace`
- Pushing a version tag matching `v*` (e.g. `git tag v0.2.0 && git push origin v0.2.0`) automatically triggers the [Release workflow](.github/workflows/release.yml) to run tests, build stripped release binaries, generate `SHA256SUMS.txt`, and publish a GitHub Release.

---

## License

GShare is free software licensed under the **GNU General Public License v3.0 or later (`GPL-3.0-or-later`)**. See [LICENSE](LICENSE) for full details.
