# -*- mode: python ; coding: utf-8 -*-
"""
Unified cross-platform PyInstaller spec for SpySpotter Desktop (Linux, Windows, macOS).
Automatically bundles vendor/platform-tools/* if present.
"""

import os
import platform
from pathlib import Path

block_cipher = None
ROOT = Path(SPECPATH)

# Optional bundled ADB binaries (drop platform-tools into vendor/platform-tools/)
bundled_datas = []
vendor_pt = ROOT / "vendor" / "platform-tools"
if vendor_pt.is_dir():
    for item in vendor_pt.iterdir():
        if item.is_file():
            bundled_datas.append((str(item), "platform-tools"))

a = Analysis(
    ["launcher.py"],
    pathex=[str(ROOT)],
    binaries=[],
    datas=bundled_datas,
    hiddenimports=[
        "spyspotter_adb",
        "spyspotter_ios",
        "spyspotter_gui",
        "tkinter",
        "tkinter.ttk",
        "tkinter.filedialog",
        "tkinter.messagebox",
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["pytest", "unittest"],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

is_macos = platform.system() == "Darwin"

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="SpySpotterDesktop",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    console=False,  # GUI mode (no terminal window)
    disable_windowed_traceback=False,
    argv_emulation=is_macos,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)

coll = COLLECT(
    exe,
    a.binaries,
    a.zipfiles,
    a.datas,
    strip=False,
    upx=True,
    upx_exclude=[],
    name="SpySpotterDesktop",
)

if is_macos:
    app = BUNDLE(
        coll,
        name="SpySpotterDesktop.app",
        icon=None,
        bundle_identifier="app.spyspotter.desktop",
        info_plist={
            "CFBundleShortVersionString": "1.0.0",
            "NSHighResolutionCapable": True,
        },
    )
