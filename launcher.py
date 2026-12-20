#!/usr/bin/env python3
"""
PyInstaller entrypoint for SpySpotter Desktop.
Prepends bundled platform-tools (adb) to PATH when running as a frozen app
so non-technical users do not need Android Studio or adb pre-installed.
"""

import os
import sys
from pathlib import Path


def _configure_bundled_adb_path() -> None:
    candidates = []
    if getattr(sys, "frozen", False):
        meipass = Path(getattr(sys, "_MEIPASS", Path(sys.executable).resolve().parent))
        candidates.append(meipass / "platform-tools")
        candidates.append(Path(sys.executable).resolve().parent / "platform-tools")
    else:
        here = Path(__file__).resolve().parent
        candidates.append(here / "vendor" / "platform-tools")

    existing = [str(p) for p in candidates if p.is_dir()]
    if existing:
        os.environ["PATH"] = os.pathsep.join(existing + [os.environ.get("PATH", "")])


if __name__ == "__main__":
    _configure_bundled_adb_path()
    import spyspotter_gui
    raise SystemExit(spyspotter_gui.main())
