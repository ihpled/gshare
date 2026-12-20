#!/usr/bin/env bash
# Zero-root user installation script for GShare (Fedora / GNOME 48-51).
# Installs release binaries, SVG icon, .desktop file, systemd --user daemon,
# GNOME Shell Quick Setting extension, and Nautilus Python context-menu extension.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN_DIR="${HOME}/.local/bin"
ICON_DIR="${HOME}/.local/share/icons/hicolor/scalable/apps"
SYMBOLIC_ICON_DIR="${HOME}/.local/share/icons/hicolor/symbolic/apps"
APP_DIR="${HOME}/.local/share/applications"
SYSTEMD_DIR="${HOME}/.config/systemd/user"
GS_EXT_DIR="${HOME}/.local/share/gnome-shell/extensions"
NAUTILUS_EXT_DIR="${HOME}/.local/share/nautilus-python/extensions"

echo "==> [1/6] Building release binaries (gshared, gshare, gshare-cli)..."
cargo build --release --workspace --manifest-path "${REPO_ROOT}/Cargo.toml"

echo "==> [2/6] Installing binaries to ${BIN_DIR}..."
mkdir -p "${BIN_DIR}"
# Stop running user daemon before replacing binary to avoid ETXTBSY
systemctl --user stop gshared.service 2>/dev/null || true
pkill -x gshared 2>/dev/null || true
sleep 0.2
install -m 0755 "${REPO_ROOT}/target/release/gshared" "${BIN_DIR}/gshared"
install -m 0755 "${REPO_ROOT}/target/release/gshare" "${BIN_DIR}/gshare"
install -m 0755 "${REPO_ROOT}/target/release/gshare-cli" "${BIN_DIR}/gshare-cli"

echo "==> [3/6] Installing SVG icons and desktop entry..."
mkdir -p "${ICON_DIR}" "${SYMBOLIC_ICON_DIR}" "${APP_DIR}"
install -m 0644 "${REPO_ROOT}/data/org.gshare.App.svg" "${ICON_DIR}/org.gshare.App.svg"
install -m 0644 "${REPO_ROOT}/data/org.gshare.App-symbolic.svg" "${SYMBOLIC_ICON_DIR}/org.gshare.App-symbolic.svg"
sed "s|@BINDIR@|${BIN_DIR}|g" "${REPO_ROOT}/data/org.gshare.App.desktop.in" > "${APP_DIR}/org.gshare.App.desktop"
chmod 0644 "${APP_DIR}/org.gshare.App.desktop"
command -v gtk-update-icon-cache >/dev/null 2>&1 && gtk-update-icon-cache -f -t "${HOME}/.local/share/icons/hicolor" 2>/dev/null || true
command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database "${APP_DIR}" 2>/dev/null || true

echo "==> [4/6] Installing and enabling systemd --user service (gshared.service)..."
mkdir -p "${SYSTEMD_DIR}"
sed "s|@BINDIR@|${BIN_DIR}|g" "${REPO_ROOT}/data/gshared.service.in" > "${SYSTEMD_DIR}/gshared.service"
systemctl --user daemon-reload
systemctl --user enable --now gshared.service

echo "==> [5/6] Installing GNOME Shell Quick Setting extension (symlink)..."
mkdir -p "${GS_EXT_DIR}"
rm -rf "${GS_EXT_DIR}/gshare@org.gshare.App" 2>/dev/null || true
ln -sfn "${REPO_ROOT}/extensions/gnome-shell/gshare@mcast.gnomext.com" "${GS_EXT_DIR}/gshare@mcast.gnomext.com"
if command -v gnome-extensions >/dev/null 2>&1; then
    gnome-extensions enable gshare@mcast.gnomext.com 2>/dev/null || \
        echo "    (Nota: su Wayland una nuova estensione GNOME Shell richiede logout/login per apparire, poi 'gnome-extensions enable gshare@mcast.gnomext.com')"
fi

echo "==> [6/6] Installing Nautilus Python extension (symlink) and reloading Nautilus..."
mkdir -p "${NAUTILUS_EXT_DIR}"
ln -sfn "${REPO_ROOT}/extensions/nautilus/gshare_nautilus.py" "${NAUTILUS_EXT_DIR}/gshare_nautilus.py"
command -v nautilus >/dev/null 2>&1 && nautilus -q 2>/dev/null || true

echo ""
echo "Installazione completata!"
echo "  - Demone attivo:     systemctl --user status gshared.service"
echo "  - App GNOME:         cerca 'GShare' nelle Applicazioni (o lancia 'gshare')"
echo "  - Nautilus:          tasto destro su uno o più file -> 'Invia con Quick Share'"
echo "  - Quick Setting:     dopo logout/login abilita 'gshare@mcast.gnomext.com' (se non già attiva)"
