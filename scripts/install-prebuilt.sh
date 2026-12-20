#!/usr/bin/env bash
# Zero-root installer for a pre-built GShare release tarball.
# Installs binaries, icons, desktop entry, systemd --user daemon,
# GNOME Shell Quick Setting extension, and Nautilus Python extension.

set -euo pipefail

BUNDLE_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ -d "${BUNDLE_ROOT}/../bin" && ! -d "${BUNDLE_ROOT}/bin" ]]; then
    BUNDLE_ROOT="$(cd "${BUNDLE_ROOT}/.." && pwd)"
fi

BIN_DIR="${HOME}/.local/bin"
ICON_DIR="${HOME}/.local/share/icons/hicolor/scalable/apps"
SYMBOLIC_ICON_DIR="${HOME}/.local/share/icons/hicolor/symbolic/apps"
APP_DIR="${HOME}/.local/share/applications"
SYSTEMD_DIR="${HOME}/.config/systemd/user"
GS_EXT_DIR="${HOME}/.local/share/gnome-shell/extensions/gshare@mcast.gnomext.com"
NAUTILUS_EXT_DIR="${HOME}/.local/share/nautilus-python/extensions"

echo "==> [1/5] Installing binaries to ${BIN_DIR}..."
mkdir -p "${BIN_DIR}"
systemctl --user stop gshared.service 2>/dev/null || true
pkill -x gshared 2>/dev/null || true
sleep 0.2
install -m 0755 "${BUNDLE_ROOT}/bin/gshared" "${BIN_DIR}/gshared"
install -m 0755 "${BUNDLE_ROOT}/bin/gshare" "${BIN_DIR}/gshare"
install -m 0755 "${BUNDLE_ROOT}/bin/gshare-cli" "${BIN_DIR}/gshare-cli"

echo "==> [2/5] Installing SVG icons and desktop entry..."
mkdir -p "${ICON_DIR}" "${SYMBOLIC_ICON_DIR}" "${APP_DIR}"
install -m 0644 "${BUNDLE_ROOT}/data/org.gshare.App.svg" "${ICON_DIR}/org.gshare.App.svg"
install -m 0644 "${BUNDLE_ROOT}/data/org.gshare.App-symbolic.svg" "${SYMBOLIC_ICON_DIR}/org.gshare.App-symbolic.svg"
sed "s|@BINDIR@|${BIN_DIR}|g" "${BUNDLE_ROOT}/data/org.gshare.App.desktop.in" > "${APP_DIR}/org.gshare.App.desktop"
chmod 0644 "${APP_DIR}/org.gshare.App.desktop"
command -v gtk-update-icon-cache >/dev/null 2>&1 && gtk-update-icon-cache -f -t "${HOME}/.local/share/icons/hicolor" 2>/dev/null || true
command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database "${APP_DIR}" 2>/dev/null || true

echo "==> [3/5] Installing and enabling systemd --user service (gshared.service)..."
mkdir -p "${SYSTEMD_DIR}"
sed "s|@BINDIR@|${BIN_DIR}|g" "${BUNDLE_ROOT}/data/gshared.service.in" > "${SYSTEMD_DIR}/gshared.service"
systemctl --user daemon-reload
systemctl --user enable --now gshared.service

echo "==> [4/5] Installing GNOME Shell Quick Setting extension..."
rm -rf "${HOME}/.local/share/gnome-shell/extensions/gshare@org.gshare.App" "${GS_EXT_DIR}"
mkdir -p "${GS_EXT_DIR}/icons"
install -m 0644 "${BUNDLE_ROOT}/extensions/gnome-shell/gshare@mcast.gnomext.com/metadata.json" "${GS_EXT_DIR}/metadata.json"
install -m 0644 "${BUNDLE_ROOT}/extensions/gnome-shell/gshare@mcast.gnomext.com/extension.js" "${GS_EXT_DIR}/extension.js"
install -m 0644 "${BUNDLE_ROOT}/extensions/gnome-shell/gshare@mcast.gnomext.com/icons/gshare-symbolic.svg" "${GS_EXT_DIR}/icons/gshare-symbolic.svg"
if command -v gnome-extensions >/dev/null 2>&1; then
    gnome-extensions enable gshare@mcast.gnomext.com 2>/dev/null || \
        echo "    (Note: on Wayland, log out and back in for the new GNOME Shell extension to appear, then run 'gnome-extensions enable gshare@mcast.gnomext.com')"
fi

echo "==> [5/5] Installing Nautilus Python extension and reloading Nautilus..."
mkdir -p "${NAUTILUS_EXT_DIR}"
install -m 0644 "${BUNDLE_ROOT}/extensions/nautilus/gshare_nautilus.py" "${NAUTILUS_EXT_DIR}/gshare_nautilus.py"
command -v nautilus >/dev/null 2>&1 && nautilus -q 2>/dev/null || true

echo ""
echo "GShare installation complete!"
echo "  - Daemon status:   systemctl --user status gshared.service"
echo "  - GNOME App:       launch 'GShare' from Applications (or run 'gshare')"
echo "  - Nautilus:        right-click files -> 'Send with Quick Share'"
echo "  - Quick Setting:   after logout/login, enable 'gshare@mcast.gnomext.com' if not already active"
