#!/usr/bin/env bash
set -euo pipefail

# SpySpotter Desktop — macOS PyInstaller Builder (.app + optional .dmg)
# Usage:
#   ./build_macos.sh
#   ./build_macos.sh --dmg

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

MAKE_DMG=0
if [[ "${1:-}" == "--dmg" ]]; then
  MAKE_DMG=1
fi

if [[ ! -d ".venv" ]]; then
  python3 -m venv .venv
fi

source .venv/bin/activate
pip install --upgrade pip pyinstaller

echo "[*] Building SpySpotterDesktop.app..."
pyinstaller --clean --noconfirm spyspotter_desktop.spec

APP_PATH="$ROOT_DIR/dist/SpySpotterDesktop.app"
echo "[+] Built macOS app: $APP_PATH"

if [[ "$MAKE_DMG" -eq 1 ]]; then
  DMG_PATH="$ROOT_DIR/dist/SpySpotterDesktop-macOS.dmg"
  rm -f "$DMG_PATH"
  hdiutil create -volname "SpySpotter Desktop" -srcfolder "$APP_PATH" -ov -format UDZO "$DMG_PATH"
  echo "[+] Built DMG installer: $DMG_PATH"
fi
