#!/usr/bin/env bash
set -euo pipefail

# SpySpotter Desktop — Linux PyInstaller Builder
# Usage:
#   ./build_linux.sh              # Build standalone Linux app
#   ./build_linux.sh --bundle-adb # Also copy local Android SDK adb into the app bundle

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

BUNDLE_ADB=0
if [[ "${1:-}" == "--bundle-adb" ]]; then
  BUNDLE_ADB=1
fi

echo "[*] Checking Python 3 and Tkinter..."
python3 -c "import tkinter" 2>/dev/null || {
  echo "[ERROR] Python tkinter is not installed."
  echo "  Arch/Manjaro:  sudo pacman -S tk"
  echo "  Ubuntu/Debian: sudo apt install python3-tk"
  echo "  Fedora:        sudo dnf install python3-tkinter"
  exit 1
}

if [[ "$BUNDLE_ADB" -eq 1 ]]; then
  ADB_SRC="${HOME}/Android/Sdk/platform-tools/adb"
  if [[ ! -f "$ADB_SRC" ]]; then
    ADB_SRC="$(command -v adb || true)"
  fi
  if [[ -n "$ADB_SRC" && -f "$ADB_SRC" ]]; then
    mkdir -p "$ROOT_DIR/vendor/platform-tools"
    cp -f "$ADB_SRC" "$ROOT_DIR/vendor/platform-tools/adb"
    chmod +x "$ROOT_DIR/vendor/platform-tools/adb"
    echo "[+] Bundled ADB from: $ADB_SRC"
  else
    echo "[!] --bundle-adb requested, but no local adb binary was found."
  fi
fi

if [[ ! -d ".venv" ]]; then
  echo "[*] Creating build virtualenv (.venv)..."
  python3 -m venv .venv
fi

source .venv/bin/activate
pip install --upgrade pip pyinstaller

echo "[*] Building SpySpotterDesktop with PyInstaller..."
pyinstaller --clean --noconfirm spyspotter_desktop.spec

# Create clickable .desktop launcher
BIN_PATH="$ROOT_DIR/dist/SpySpotterDesktop/SpySpotterDesktop"
DESKTOP_FILE="$ROOT_DIR/dist/SpySpotterDesktop.desktop"
cat > "$DESKTOP_FILE" <<EOF
[Desktop Entry]
Type=Application
Name=SpySpotter Desktop
Comment=USB Forensic Stalkerware Scanner for Android & iPhone Backups
Exec=${BIN_PATH}
Terminal=false
Categories=Utility;Security;
EOF
chmod +x "$DESKTOP_FILE"

echo ""
echo "[+] Build complete!"
echo "    Executable:       $BIN_PATH"
echo "    Desktop launcher: $DESKTOP_FILE"
echo "    (Copy the .desktop file to ~/.local/share/applications/ to add it to your app menu.)"
