# SpySpotter Desktop — Standalone App Packager

Packages `spyspotter_gui.py` + `spyspotter_adb.py` into a clickable standalone desktop application for **Linux**, **Windows**, and **macOS** using PyInstaller—with optional bundled `adb` so end users do not need Python or Android Studio installed.

## 1. Build Locally on Linux (Your Current Machine)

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

PyInstaller builds natively for the OS it runs on. Push this folder to a GitHub repository and run the included `.github/workflows/build-desktop.yml` workflow (or push a tag like `v0.1.0`) to automatically download official ADB Platform Tools and build **Linux, Windows, and macOS** packages in parallel.
