# SpySpotter Desktop v1.2.0 — Standalone Forensic Scanner

Unified Android (USB ADB) and iPhone (iOS Backup) forensic stalkerware & spyware scanner by **Wright Digital, LLC** (`spyspotter.app`). Packages `spyspotter_gui.py`, `spyspotter_adb.py`, and `spyspotter_ios.py` into a clickable standalone desktop application for **Linux**, **Windows**, and **macOS** using PyInstaller—with zero third-party Python runtime dependencies.

## What's New in v1.2.0

- **Synced Multi-Feed Threat Intelligence (Android & iOS)**: Automatically merges [Echap Stalkerware Indicators](https://github.com/AssoEchap/stalkerware-indicators) (`ioc.yaml`, `samples.csv`, `hosts_full`), [AmnestyTech Investigations](https://github.com/AmnestyTech/investigations) (`pegasus.stix2` & `cytrox.stix2`), and the [Intellexa Predator IOC Blocklist](https://raw.githubusercontent.com/0n1cOn3/The-Intellexa-Blocklist/main/hosts).
- **One-Click "Start Shizuku (USB)" Button**: Wakes up Shizuku over USB on Android 8–10 phones that do not have Wireless Debugging (also available via CLI: `python3 spyspotter_adb.py --start-shizuku`).
- **Deep System Parity with Mobile Pro**: Adds `/data/local/tmp` staging checks, SELinux (`getenforce`) & Verified Boot (`ro.boot.verifiedbootstate`) checks, Private DNS IOC checks, active third-party wake-lock auditing, and Pixel/Google System Service false-positive exclusions (`Android System Key Verifier`, `SafetyCore`, `Private Compute Services`, etc.).
- **Zero-Click Forensic Heuristics (v1.2.0)**: Adds **iOS `sysdiagnose` (`.tar.gz`) & `Shutdown.log` anomaly analysis** (detecting Pegasus/Triangulation-style temporary-path processes and IOC domain hits) plus **Android USB zero-click trace checks** (fileless/tmp-path running processes, `dumpsys dropbox` native crash/tombstone spikes in media/messaging parsers, and security patch age alerts).
- **Tamper-Evident SHA-256 HTML Forensic Reports**: Every Android and iOS HTML report embeds a canonical-body SHA-256 integrity seal (also recorded in optional JSON exports).

## 1. Build Locally on Linux

```bash
chmod +x build_linux.sh
./build_linux.sh --bundle-adb
```

- `--bundle-adb` automatically copies your Android Studio `adb` binary (`~/Android/Sdk/platform-tools/adb`) into the packaged app.
- Output lands in `dist/SpySpotterDesktop/SpySpotterDesktop` along with a clickable `dist/SpySpotterDesktop.desktop` file.

## 2. Build Locally on Windows

1. *(Optional, recommended for end users)* Download Google's [Android Platform Tools for Windows](https://developer.android.com/tools/releases/platform-tools) and place `adb.exe`, `AdbWinApi.dll`, and `AdbWinUsbApi.dll` inside `vendor\platform-tools\`.
2. Double-click `build_windows.bat`.
3. Zip and share the resulting `dist\SpySpotterDesktop\` folder (users double-click `SpySpotterDesktop.exe`).

## 3. Build Locally on macOS

1. *(Optional)* Place Google's macOS `adb` binary inside `vendor/platform-tools/`.
2. Run:

```bash
chmod +x build_macos.sh
./build_macos.sh --dmg
```

## 4. Build All 3 OSes Automatically via GitHub Actions

Push this folder to `LambChopsII/spyspotter` and push a version tag (e.g., `v1.2.0`) or trigger `.github/workflows/build-desktop.yml` manually to automatically bundle official ADB Platform Tools and build **Linux, Windows, and macOS** packages in parallel.
