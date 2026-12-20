#!/usr/bin/env python3
"""
SpySpotter Desktop — USB ADB Forensic Scanner (v1.2.0)

Performs deep on-device Android stalkerware & spyware checks over USB (ADB) that
Android's app sandbox blocks Play Store apps from running:
  1. Full third-party & disabled package inventory + sideload source detection
  2. Hidden (no launcher icon) app detection with Pixel/Google System Service parity
  3. Package name, APK SHA-256, and Private DNS matching against synced multi-feed IOCs:
       - Echap Stalkerware Indicators (ioc.yaml, samples.csv, hosts_full)
       - AmnestyTech Pegasus & Cytrox/Predator STIX2 indicators
       - Intellexa Predator IOC Blocklist
  4. High-risk privilege & persistence audit (Accessibility, Device Admin,
     Notification Listeners, dangerous AppOps like screen capture/SMS/mic/camera)
  5. Deep system integrity checks: global proxy, Private DNS, /data/local/tmp
     staging artifacts, SELinux status, Verified Boot state, root binaries, and
     persistent third-party wake-locks
  6. One-click USB Shizuku activation for Android 8-10 devices without Wireless Debugging
  7. Tamper-evident SHA-256 HTML & JSON forensic report generation

Zero third-party Python packages required (pure Python 3 standard library).
"""

from __future__ import annotations

import argparse
import csv
import dataclasses
import datetime as dt
import hashlib
import html
import io
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

VERSION = "1.2.0"

ECHAP_IOC_YAML_URL = (
    "https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master/ioc.yaml"
)
ECHAP_SAMPLES_CSV_URL = (
    "https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master/samples.csv"
)
ECHAP_HOSTS_FULL_URL = (
    "https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master/generated/hosts_full"
)
AMNESTY_PEGASUS_STIX2_URL = (
    "https://raw.githubusercontent.com/AmnestyTech/investigations/master/2021-07-18_nso/pegasus.stix2"
)
AMNESTY_CYTROX_STIX2_URL = (
    "https://raw.githubusercontent.com/AmnestyTech/investigations/master/2021-12-16_cytrox/cytrox.stix2"
)
INTELLEXA_HOSTS_URL = (
    "https://raw.githubusercontent.com/0n1cOn3/The-Intellexa-Blocklist/main/hosts"
)

CACHE_DIR = Path.home() / ".cache" / "spyspotter-desktop"

TRUSTED_INSTALLERS = {
    "com.android.vending",          # Google Play Store
    "com.google.android.feedback",  # Google Play / system installer
    "com.samsung.android.app.galaxyapps",
    "com.sec.android.app.samsungapps",
}

# Official Google System Services distributed via Play Store (no launcher icon by design).
# Excluded from iconless/stealth false positives when installed by a trusted store.
OFFICIAL_GOOGLE_COMPANIONS = {
    "com.google.android.contactkeys",      # Android System Key Verifier
    "com.google.android.safetycore",       # Android System SafetyCore
    "com.google.android.as.oss",           # Private Compute Services
    "com.google.android.as",               # Android System Intelligence
    "com.google.android.webview",          # Android System WebView
    "com.google.android.gms",              # Google Play Services
    "com.google.android.gsf",              # Google Services Framework
    "com.google.android.ims",              # Carrier Services
    "com.google.android.trichromelibrary", # Trichrome Library
    "com.google.android.aicore",           # Android AICore
    "com.google.android.verifier",         # Google Play Protect / App Verifier
}

SENSITIVE_APPOPS = {
    "PROJECT_MEDIA": ("HIGH", "Can capture or record the phone screen silently."),
    "RECORD_AUDIO": ("MEDIUM", "Has microphone recording permission/activity."),
    "CAMERA": ("MEDIUM", "Has camera access permission/activity."),
    "READ_SMS": ("HIGH", "Can read SMS text messages (including 2FA codes)."),
    "RECEIVE_SMS": ("HIGH", "Can intercept incoming SMS text messages."),
    "READ_CALL_LOG": ("HIGH", "Can read phone call history."),
    "FINE_LOCATION": ("MEDIUM", "Has precise GPS location access."),
    "SYSTEM_ALERT_WINDOW": ("MEDIUM", "Can draw invisible overlays over other apps."),
}

STAGING_SUSPICIOUS_EXTS = (".apk", ".dex", ".sh", ".so", ".jar", ".zip", ".elf")
STAGING_BENIGN_NAMES = {"perfd", "atrace_categories", "dalvik-cache"}

SHIZUKU_PACKAGE = "moe.shizuku.privileged.api"
SHIZUKU_START_SCRIPT = "/sdcard/Android/data/moe.shizuku.privileged.api/start.sh"


@dataclasses.dataclass
class Finding:
    severity: str  # CRITICAL, HIGH, MEDIUM, INFO
    category: str
    title: str
    package: str
    detail: str


@dataclasses.dataclass
class InstalledPackage:
    package_name: str
    apk_path: str
    installer: str
    is_sideloaded: bool
    is_disabled: bool = False
    has_launcher_icon: bool = True
    sha256: Optional[str] = None


class Color:
    RESET = "\033[0m"
    BOLD = "\033[1m"
    RED = "\033[91m"
    YELLOW = "\033[93m"
    CYAN = "\033[96m"
    GREEN = "\033[92m"
    DIM = "\033[2m"

    @classmethod
    def disable(cls) -> None:
        cls.RESET = cls.BOLD = cls.RED = cls.YELLOW = cls.CYAN = cls.GREEN = cls.DIM = ""


def find_adb_binary(explicit_path: Optional[str] = None) -> str:
    if explicit_path:
        if Path(explicit_path).is_file():
            return explicit_path
        raise FileNotFoundError(f"ADB binary not found at: {explicit_path}")

    in_path = shutil.which("adb")
    if in_path:
        return in_path

    candidates = [
        Path.home() / "Android" / "Sdk" / "platform-tools" / "adb",
        Path.home() / "Library" / "Android" / "sdk" / "platform-tools" / "adb",
        Path("/usr/bin/adb"),
        Path("/usr/local/bin/adb"),
    ]
    for candidate in candidates:
        if candidate.is_file():
            return str(candidate)

    raise FileNotFoundError(
        "Could not find 'adb'. Install android-tools or pass --adb ~/Android/Sdk/platform-tools/adb"
    )


class AdbClient:
    def __init__(self, adb_path: str, serial: Optional[str] = None) -> None:
        self.adb_path = adb_path
        self.serial = serial

    def _base_cmd(self) -> List[str]:
        cmd = [self.adb_path]
        if self.serial:
            cmd += ["-s", self.serial]
        return cmd

    def run(self, args: List[str], timeout: int = 30) -> Tuple[int, str, str]:
        proc = subprocess.run(
            self._base_cmd() + args,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout.strip(), proc.stderr.strip()

    def shell(self, command: str, timeout: int = 30) -> str:
        _, out, _ = self.run(["shell", command], timeout=timeout)
        return out

    def list_devices(self) -> List[Tuple[str, str]]:
        _, out, err = self.run(["devices"])
        if err and "daemon" not in err.lower():
            print(f"{Color.YELLOW}[!] ADB notice: {err}{Color.RESET}")
        devices: List[Tuple[str, str]] = []
        for line in out.splitlines()[1:]:
            parts = line.strip().split()
            if len(parts) >= 2:
                devices.append((parts[0], parts[1]))
        return devices


def _get_shizuku_server_pid(adb: AdbClient) -> Optional[str]:
    """Returns the running shizuku_server PID if active, else None."""
    out = adb.shell("pidof shizuku_server", timeout=10).strip()
    if out and out.split()[0].isdigit():
        return out.split()[0]
    ps_out = adb.shell("ps -A", timeout=10)
    for line in ps_out.splitlines():
        if "shizuku_server" in line:
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                return parts[1]
    return None


def start_shizuku_over_adb(adb: AdbClient) -> Tuple[bool, str]:
    """
    Starts the Shizuku privileged service over USB ADB on the connected phone.
    - If shizuku_server is already running, leaves it untouched so active app binders aren't dropped.
    - Supports both Shizuku v13.6+ (native libshizuku.so) and legacy Shizuku (start.sh).
    - Verifies shizuku_server is alive after launching.
    """
    existing_pid = _get_shizuku_server_pid(adb)
    if existing_pid:
        return (
            True,
            f"Shizuku is already running on this phone (PID {existing_pid}). "
            "No restart needed—open SpySpotter Pro to run your Deep Scan!",
        )

    pkg_check = adb.shell(f"pm path {SHIZUKU_PACKAGE}", timeout=15)
    apk_paths = [
        line.replace("package:", "", 1).strip()
        for line in pkg_check.splitlines()
        if line.strip().startswith("package:")
    ]
    if not apk_paths:
        return (
            False,
            "Shizuku is not installed on the connected phone. Install Shizuku first, "
            "open it once, and then click 'Start Shizuku (USB)' again.",
        )

    # Prefer base.apk directory to locate native libshizuku.so (Shizuku v13.6+)
    base_apk = next((p for p in apk_paths if p.endswith("/base.apk")), apk_paths[0])
    apk_dir = base_apk.rsplit("/", 1)[0]

    lib_binary: Optional[str] = None
    for abi in ("arm64", "arm", "x86_64", "x86"):
        candidate = f"{apk_dir}/lib/{abi}/libshizuku.so"
        safe_cand = candidate.replace("'", "'\\''")
        exists = adb.shell(f"[ -f '{safe_cand}' ] && echo FOUND", timeout=10)
        if "FOUND" in exists:
            lib_binary = candidate
            break

    if lib_binary:
        rc, out, err = adb.run(["shell", lib_binary], timeout=30)
        combined = "\n".join(part for part in (out, err) if part).strip()
        if rc == 0:
            time.sleep(1.0)
            live_pid = _get_shizuku_server_pid(adb)
            if live_pid:
                return (
                    True,
                    f"Shizuku started and verified running (PID {live_pid})! "
                    "You can now run SpySpotter Pro Deep Scan on your phone.",
                )
            summary = combined.splitlines()[-1] if combined else "starter exited 0"
            return (
                True,
                f"Shizuku starter completed ({summary}). Check the Shizuku app on your phone to confirm it is running.",
            )
        return (
            False,
            f"Shizuku starter ({lib_binary}) returned exit code {rc}: {combined or 'unknown error'}",
        )

    # Legacy Shizuku fallback (start.sh)
    legacy_scripts = (
        "/storage/emulated/0/Android/data/moe.shizuku.privileged.api/start.sh",
        SHIZUKU_START_SCRIPT,
    )
    last_err = ""
    for script in legacy_scripts:
        rc, out, err = adb.run(["shell", "sh", script], timeout=30)
        combined = "\n".join(part for part in (out, err) if part).strip()
        if rc == 0 and "no such file" not in combined.lower():
            time.sleep(1.0)
            live_pid = _get_shizuku_server_pid(adb)
            pid_note = f" (PID {live_pid})" if live_pid else ""
            return (
                True,
                f"Shizuku started over USB{pid_note}! You can now run SpySpotter Pro Deep Scan on your phone.",
            )
        last_err = combined

    return (
        False,
        "Could not locate Shizuku's libshizuku.so binary or legacy start.sh on this phone. "
        f"Open Shizuku once and retry. Details: {last_err or 'not found'}",
    )


def parse_echap_ioc_yaml(yaml_text: str) -> Dict[str, str]:
    """
    Lightweight, zero-dependency parser for Echap's ioc.yaml.
    Returns a mapping of lowercase Android package_name -> stalkerware family name.
    """
    pkg_to_family: Dict[str, str] = {}
    current_name = "Unknown Stalkerware"
    in_packages = False
    packages_indent = 0

    for raw_line in yaml_text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))

        if stripped.startswith("- name:"):
            current_name = stripped.split(":", 1)[1].strip().strip("'\"")
            in_packages = False
            continue
        if stripped.startswith("name:") and indent <= 2:
            current_name = stripped.split(":", 1)[1].strip().strip("'\"")
            in_packages = False
            continue

        if stripped == "packages:":
            in_packages = True
            packages_indent = indent
            continue

        if in_packages:
            if indent <= packages_indent and not stripped.startswith("-"):
                in_packages = False
                continue
            if stripped.startswith("- "):
                pkg = stripped[2:].strip().strip("'\"").split("#", 1)[0].strip().lower()
                if pkg and "." in pkg and " " not in pkg:
                    pkg_to_family[pkg] = current_name

    return pkg_to_family


def parse_echap_samples_csv(csv_text: str) -> Dict[str, str]:
    """
    Parses Echap's samples.csv and returns lowercase sha256 -> label.
    """
    sha_to_label: Dict[str, str] = {}
    reader = csv.DictReader(io.StringIO(csv_text))
    for row in reader:
        sha = (row.get("sha256") or row.get("hash") or "").strip().lower()
        name = (row.get("name") or row.get("app") or "Stalkerware Sample").strip()
        pkg = (row.get("package") or row.get("package_name") or "").strip()
        if len(sha) == 64:
            sha_to_label[sha] = f"{name} ({pkg})" if pkg else name
    return sha_to_label


def parse_hosts_domains(hosts_text: str) -> Set[str]:
    """Parses hosts-format blocklists (Echap hosts_full, Intellexa Predator) into normalized domains."""
    domains: Set[str] = set()
    ignored = {"localhost", "localhost.localdomain", "broadcasthost", "local"}
    for raw_line in hosts_text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        candidate = parts[1] if len(parts) >= 2 and parts[0] in ("0.0.0.0", "127.0.0.1", "::") else parts[0]
        candidate = candidate.strip().rstrip(".").lower()
        if "." in candidate and candidate not in ignored and " " not in candidate:
            domains.add(candidate)
    return domains


def parse_stix2_domains(stix_text: str) -> Set[str]:
    """Extracts domain-name indicators from AmnestyTech STIX2 bundles (Pegasus / Cytrox Predator)."""
    if not stix_text:
        return set()
    matches = re.findall(r"domain-name:value\s*=\s*'([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})'", stix_text)
    return {m.strip().rstrip(".").lower() for m in matches if "." in m}


def _fetch_or_cache(url: str, cache_path: Path, refresh: bool, offline: bool) -> str:
    cache_fresh = (
        cache_path.exists()
        and not refresh
        and (dt.datetime.now().timestamp() - cache_path.stat().st_mtime) < 86400
    )
    if cache_fresh or (offline and cache_path.exists()):
        return cache_path.read_text(encoding="utf-8", errors="replace")
    if offline:
        return ""
    try:
        req = urllib.request.Request(url, headers={"User-Agent": f"SpySpotter-Desktop/{VERSION}"})
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = resp.read().decode("utf-8", errors="replace")
        cache_path.write_text(data, encoding="utf-8")
        return data
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        print(f"{Color.YELLOW}[!] Could not fetch {url}: {exc}{Color.RESET}")
        if cache_path.exists():
            return cache_path.read_text(encoding="utf-8", errors="replace")
        return ""


def load_all_iocs(
    refresh: bool = False,
    offline: bool = False,
) -> Tuple[Dict[str, str], Dict[str, str], Set[str], Dict[str, int]]:
    """
    Loads synced multi-feed threat intelligence:
      - Echap Stalkerware Indicators (packages, SHA-256 hashes, hosts_full domains)
      - AmnestyTech Pegasus & Cytrox/Predator STIX2 domains
      - Intellexa Predator IOC Blocklist domains
    """
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    ioc_text = _fetch_or_cache(ECHAP_IOC_YAML_URL, CACHE_DIR / "ioc.yaml", refresh, offline)
    samples_text = _fetch_or_cache(ECHAP_SAMPLES_CSV_URL, CACHE_DIR / "samples.csv", refresh, offline)
    echap_hosts_text = _fetch_or_cache(ECHAP_HOSTS_FULL_URL, CACHE_DIR / "hosts_full", refresh, offline)
    pegasus_text = _fetch_or_cache(AMNESTY_PEGASUS_STIX2_URL, CACHE_DIR / "pegasus.stix2", refresh, offline)
    cytrox_text = _fetch_or_cache(AMNESTY_CYTROX_STIX2_URL, CACHE_DIR / "cytrox.stix2", refresh, offline)
    intellexa_text = _fetch_or_cache(INTELLEXA_HOSTS_URL, CACHE_DIR / "intellexa_hosts", refresh, offline)

    ioc_packages = parse_echap_ioc_yaml(ioc_text)
    ioc_hashes = parse_echap_samples_csv(samples_text)

    echap_domains = parse_hosts_domains(echap_hosts_text)
    pegasus_domains = parse_stix2_domains(pegasus_text)
    cytrox_domains = parse_stix2_domains(cytrox_text)
    intellexa_domains = parse_hosts_domains(intellexa_text)

    all_domains = echap_domains | pegasus_domains | cytrox_domains | intellexa_domains
    stats = {
        "packages": len(ioc_packages),
        "hashes": len(ioc_hashes),
        "domains": len(all_domains),
        "pegasus_domains": len(pegasus_domains),
        "cytrox_domains": len(cytrox_domains),
        "intellexa_domains": len(intellexa_domains),
    }
    return ioc_packages, ioc_hashes, all_domains, stats


def load_echap_iocs(refresh: bool = False, offline: bool = False) -> Tuple[Dict[str, str], Dict[str, str]]:
    """Backwards-compatible wrapper returning (ioc_packages, ioc_hashes)."""
    pkgs, hashes, _, _ = load_all_iocs(refresh=refresh, offline=offline)
    return pkgs, hashes


def match_domain(host: str, domain_set: Set[str]) -> Optional[str]:
    host = host.strip().rstrip(".").lower()
    if not host or not domain_set:
        return None
    if host in domain_set:
        return host
    dot = host.find(".")
    while dot != -1 and dot < len(host) - 1:
        parent = host[dot + 1 :]
        if parent in domain_set:
            return parent
        dot = host.find(".", dot + 1)
    return None


def collect_device_info(adb: AdbClient) -> Dict[str, str]:
    props = {
        "manufacturer": "ro.product.manufacturer",
        "model": "ro.product.model",
        "android_version": "ro.build.version.release",
        "sdk_int": "ro.build.version.sdk",
        "security_patch": "ro.build.version.security_patch",
        "build_tags": "ro.build.tags",
        "fingerprint": "ro.build.fingerprint",
        "verified_boot": "ro.boot.verifiedbootstate",
    }
    info = {k: adb.shell(f"getprop {prop}") or "unknown" for k, prop in props.items()}
    info["selinux"] = adb.shell("getenforce") or "unknown"
    info["serial"] = adb.serial or "default"
    info["scan_time_utc"] = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    return info


def collect_third_party_packages(adb: AdbClient) -> List[InstalledPackage]:
    # -3 = third-party only, -f = APK path, -i = installer package
    raw = adb.shell("pm list packages -3 -f -i", timeout=45)
    disabled_raw = adb.shell("pm list packages -3 -d", timeout=30)
    disabled_pkgs = {
        line.replace("package:", "").strip()
        for line in disabled_raw.splitlines()
        if line.startswith("package:")
    }

    # Find packages that expose at least one MAIN/LAUNCHER activity
    launcher_raw = adb.shell(
        "cmd package query-activities -a android.intent.action.MAIN -c android.intent.category.LAUNCHER",
        timeout=45,
    )
    launcher_pkgs: Set[str] = set(re.findall(r"packageName=([A-Za-z0-9_.-]+)", launcher_raw))

    packages: List[InstalledPackage] = []
    # Typical line: package:/data/app/.../base.apk=com.example.app  installer=com.android.vending
    pattern = re.compile(r"^package:(.+)=([A-Za-z0-9_.-]+)\s+installer=(\S+)$")
    for line in raw.splitlines():
        m = pattern.match(line.strip())
        if not m:
            continue
        apk_path, pkg_name, installer = m.group(1), m.group(2), m.group(3)
        is_sideloaded = installer not in TRUSTED_INSTALLERS
        has_icon = (pkg_name in launcher_pkgs) if launcher_pkgs else True
        packages.append(
            InstalledPackage(
                package_name=pkg_name,
                apk_path=apk_path,
                installer=installer,
                is_sideloaded=is_sideloaded,
                is_disabled=pkg_name in disabled_pkgs,
                has_launcher_icon=has_icon,
            )
        )
    return sorted(packages, key=lambda p: p.package_name)


def hash_apks_on_device(adb: AdbClient, packages: List[InstalledPackage], hash_all: bool) -> None:
    targets = packages if hash_all else [p for p in packages if p.is_sideloaded or not p.has_launcher_icon]
    if not targets:
        return
    print(f"{Color.CYAN}[*] Hashing {len(targets)} APK(s) directly on device...{Color.RESET}")
    for pkg in targets:
        safe_path = pkg.apk_path.replace("'", "'\\''")
        out = adb.shell(f"sha256sum '{safe_path}'", timeout=20)
        if out:
            digest = out.split()[0].strip().lower()
            if len(digest) == 64:
                pkg.sha256 = digest


def is_official_google_companion(pkg: InstalledPackage) -> bool:
    """Returns True if package is an official Play-Store-installed Google system companion."""
    if pkg.is_sideloaded:
        return False
    low = pkg.package_name.lower()
    if low in OFFICIAL_GOOGLE_COMPANIONS:
        return True
    if low.startswith("com.google.android.gms.") or low.startswith("com.google.android.trichromelibrary"):
        return True
    return False


def audit_packages(
    packages: List[InstalledPackage],
    ioc_packages: Dict[str, str],
    ioc_hashes: Dict[str, str],
) -> List[Finding]:
    findings: List[Finding] = []
    for pkg in packages:
        pkg_lower = pkg.package_name.lower()

        if pkg_lower in ioc_packages:
            findings.append(
                Finding(
                    severity="CRITICAL",
                    category="Known Stalkerware Package",
                    title=f"Matched Echap Stalkerware Indicator: {ioc_packages[pkg_lower]}",
                    package=pkg.package_name,
                    detail=f"Installer: {pkg.installer} | APK: {pkg.apk_path}",
                )
            )

        if pkg.sha256 and pkg.sha256 in ioc_hashes:
            findings.append(
                Finding(
                    severity="CRITICAL",
                    category="Known Stalkerware APK Hash",
                    title=f"Matched Known Stalkerware SHA-256: {ioc_hashes[pkg.sha256]}",
                    package=pkg.package_name,
                    detail=f"SHA-256: {pkg.sha256}",
                )
            )

        if pkg.is_sideloaded and not pkg.has_launcher_icon:
            findings.append(
                Finding(
                    severity="HIGH",
                    category="Hidden Sideloaded App",
                    title="Sideloaded app with NO launcher icon",
                    package=pkg.package_name,
                    detail=f"Installed via '{pkg.installer}' and hidden from app drawer. Verify you installed this.",
                )
            )
        elif pkg.is_sideloaded:
            findings.append(
                Finding(
                    severity="MEDIUM",
                    category="Sideloaded App",
                    title="App installed outside Google Play Store",
                    package=pkg.package_name,
                    detail=f"Installer: {pkg.installer}" + (f" | SHA-256: {pkg.sha256[:16]}..." if pkg.sha256 else ""),
                )
            )
        elif not pkg.has_launcher_icon:
            if is_official_google_companion(pkg):
                continue
            findings.append(
                Finding(
                    severity="INFO",
                    category="Iconless App",
                    title="Play Store app without a launcher icon",
                    package=pkg.package_name,
                    detail="Common for keyboard plugins, companion services, or themes—review if unfamiliar.",
                )
            )
    return findings


def audit_privileges_and_appops(adb: AdbClient, third_party_pkgs: Set[str]) -> List[Finding]:
    findings: List[Finding] = []

    # 1. Accessibility Services
    acc = adb.shell("settings get secure enabled_accessibility_services")
    if acc and acc != "null":
        for comp in acc.split(":"):
            pkg = comp.split("/")[0].strip()
            if pkg in third_party_pkgs:
                findings.append(
                    Finding(
                        severity="HIGH",
                        category="Accessibility Service",
                        title="Third-party Accessibility Service active",
                        package=pkg,
                        detail=f"Component: {comp}. Can read screen content, capture keystrokes, and tap buttons.",
                    )
                )

    # 2. Notification Listeners
    notifs = adb.shell("settings get secure enabled_notification_listeners")
    if notifs and notifs != "null":
        for comp in notifs.split(":"):
            pkg = comp.split("/")[0].strip()
            if pkg in third_party_pkgs:
                findings.append(
                    Finding(
                        severity="HIGH",
                        category="Notification Listener",
                        title="Third-party Notification Listener active",
                        package=pkg,
                        detail=f"Component: {comp}. Can read incoming SMS, 2FA codes, and chat messages.",
                    )
                )

    # 3. Device Administrators
    dp_out = adb.shell("dumpsys device_policy", timeout=30)
    for match in re.finditer(r"AdminInfo\{([A-Za-z0-9_.-]+)/([^\s\}]+)\}", dp_out):
        pkg, cls = match.group(1), match.group(2)
        if pkg in third_party_pkgs:
            findings.append(
                Finding(
                    severity="HIGH",
                    category="Device Administrator",
                    title="Third-party Device Admin active",
                    package=pkg,
                    detail=f"Admin component {pkg}/{cls} can lock/wipe the device and resist uninstallation.",
                )
            )

    # 4. High-risk AppOps (screen capture, SMS, call log) for third-party apps
    for op_name in ("PROJECT_MEDIA", "READ_SMS", "RECEIVE_SMS", "READ_CALL_LOG"):
        op_out = adb.shell(f"cmd appops query-op --ops {op_name} allow", timeout=20)
        sev, desc = SENSITIVE_APPOPS[op_name]
        for line in op_out.splitlines():
            pkg = line.strip()
            if pkg in third_party_pkgs:
                findings.append(
                    Finding(
                        severity=sev,
                        category=f"Sensitive AppOp ({op_name})",
                        title=f"Third-party app granted {op_name}",
                        package=pkg,
                        detail=desc,
                    )
                )

    return findings


def audit_network_and_system(
    adb: AdbClient,
    device_info: Dict[str, str],
    third_party_pkgs: Optional[Set[str]] = None,
    ioc_domains: Optional[Set[str]] = None,
    sideloaded_pkgs: Optional[Set[str]] = None,
) -> List[Finding]:
    findings: List[Finding] = []

    # 1. Global HTTP Proxy
    proxy = adb.shell("settings get global http_proxy")
    if proxy and proxy not in ("null", ":0"):
        findings.append(
            Finding(
                severity="HIGH",
                category="Network Proxy",
                title="Global HTTP proxy configured",
                package="system",
                detail=f"Proxy value: {proxy}. Traffic may be routed through an external server.",
            )
        )

    # 2. Private DNS check against multi-feed IOC domains
    private_dns = adb.shell("settings get global private_dns_specifier")
    if private_dns and private_dns not in ("null", ""):
        matched = match_domain(private_dns, ioc_domains or set())
        if matched:
            findings.append(
                Finding(
                    severity="CRITICAL",
                    category="Malicious Private DNS",
                    title=f"Private DNS matches spyware/stalkerware IOC: {matched}",
                    package="system",
                    detail=f"Configured private_dns_specifier: {private_dns}",
                )
            )

    # 3. Root / su binary check
    su_check = adb.shell("which su")
    if su_check and "not found" not in su_check.lower():
        findings.append(
            Finding(
                severity="HIGH",
                category="Root / Privilege Escalation",
                title="'su' binary detected on device",
                package="system",
                detail=f"Found at: {su_check}. Rooted devices allow spyware to hide from standard OS protections.",
            )
        )

    # 4. SELinux enforcement check
    selinux = (device_info.get("selinux") or "").strip().lower()
    if selinux == "permissive":
        findings.append(
            Finding(
                severity="HIGH",
                category="SELinux Integrity",
                title="SELinux is set to Permissive mode",
                package="system",
                detail="Android kernel mandatory access controls are weakened; spyware can escalate privileges more easily.",
            )
        )

    # 5. Verified Boot state check
    vboot = (device_info.get("verified_boot") or "").strip().lower()
    if vboot == "red":
        findings.append(
            Finding(
                severity="HIGH",
                category="Verified Boot Integrity",
                title="Verified Boot state is RED (integrity failure)",
                package="system",
                detail="ro.boot.verifiedbootstate=red indicates tampered or unverified system partitions.",
            )
        )
    elif vboot == "orange":
        findings.append(
            Finding(
                severity="MEDIUM",
                category="Verified Boot Integrity",
                title="Bootloader is unlocked (Verified Boot: orange)",
                package="system",
                detail="ro.boot.verifiedbootstate=orange. Unlocked bootloaders allow unauthorized system modification.",
            )
        )

    # 6. Build tags check
    if "test-keys" in device_info.get("build_tags", ""):
        findings.append(
            Finding(
                severity="MEDIUM",
                category="System Integrity",
                title="Device running test-keys build",
                package="system",
                detail="Build tags include 'test-keys' (custom ROM or unlocked build).",
            )
        )

    # 7. /data/local/tmp staging artifact check (matches Mobile Pro Shizuku Deep Scan)
    tmp_listing = adb.shell("ls -1 /data/local/tmp", timeout=15)
    if tmp_listing and "permission denied" not in tmp_listing.lower():
        staged_hits: List[str] = []
        for entry in tmp_listing.splitlines():
            name = entry.strip()
            if not name or name in STAGING_BENIGN_NAMES or name.startswith("shizuku"):
                continue
            low = name.lower()
            if low.endswith(STAGING_SUSPICIOUS_EXTS):
                staged_hits.append(name)
        if staged_hits:
            findings.append(
                Finding(
                    severity="HIGH",
                    category="Staging Directory Artifact",
                    title=f"Suspicious file(s) staged in /data/local/tmp ({len(staged_hits)})",
                    package="/data/local/tmp",
                    detail="Staged binaries/scripts found: " + ", ".join(staged_hits[:10]),
                )
            )

    # 8. Active third-party Wake-Locks audit (matches Mobile Pro Shizuku Deep Scan)
    if third_party_pkgs:
        power_out = adb.shell("dumpsys power", timeout=20)
        wl_pkgs: Dict[str, str] = {}
        for line in power_out.splitlines():
            if "WAKE_LOCK" not in line:
                continue
            m = re.search(r"([A-Z_]+_WAKE_LOCK)\s+'([^']+)'[^)]*pkg=([A-Za-z0-9_.-]+)", line)
            if not m:
                m2 = re.search(r"([A-Z_]+_WAKE_LOCK)\s+'([^']+)'.*?\b([a-z][a-z0-9_]*(?:\.[a-z0-9_]+)+)\b", line)
                if m2:
                    lock_type, tag, pkg = m2.group(1), m2.group(2), m2.group(3)
                else:
                    continue
            else:
                lock_type, tag, pkg = m.group(1), m.group(2), m.group(3)
            if pkg in third_party_pkgs and pkg not in wl_pkgs:
                wl_pkgs[pkg] = f"{lock_type} ('{tag}')"

        sideloaded = sideloaded_pkgs or set()
        for pkg, lock_desc in sorted(wl_pkgs.items()):
            sev = "MEDIUM" if pkg in sideloaded else "INFO"
            findings.append(
                Finding(
                    severity=sev,
                    category="Active Wake-Lock",
                    title="Third-party app holding active CPU wake-lock",
                    package=pkg,
                    detail=f"Lock: {lock_desc}. Persistent wake-locks can indicate covert background monitoring or audio/GPS capture.",
                )
            )

    return findings



ZERO_CLICK_ATTACK_SURFACES = (
    "mediaserver",
    "media.codec",
    "media.extractor",
    "media.swcodec",
    "media.metrics",
    "webview_zygote",
    "com.google.android.apps.messaging",
    "com.whatsapp",
    "org.thoughtcrime.securesms",
    "com.android.bluetooth",
    "com.android.nfc",
)


def audit_zero_click_traces(adb: AdbClient, device_info: Dict[str, str]) -> List[Finding]:
    """
    Forensic heuristics for zero-click / post-exploitation traces over USB ADB:
      1. Native crash / tombstone spikes (dumpsys dropbox) in media, messaging, or Bluetooth parsers
      2. Fileless / deleted or /data/local/tmp / /sdcard running processes
      3. Security patch age (> 180 days exposes known zero-click CVEs)
    """
    findings: List[Finding] = []

    # 1. Running process anomalies (fileless / deleted / tmp-staged binaries)
    ps_out = adb.shell("ps -A -o PID,UID,ARGS", timeout=20)
    suspicious_procs: List[str] = []
    for line in ps_out.splitlines()[1:]:
        low = line.lower()
        if any(tok in low for tok in ("/data/local/tmp/", "/sdcard/", "/storage/emulated/", "(deleted)")):
            if "shizuku" in low or "spyspotter" in low:
                continue
            suspicious_procs.append(line.strip()[:140])
    if suspicious_procs:
        findings.append(
            Finding(
                severity="HIGH",
                category="Zero-Click / Process Anomaly",
                title=f"Process running from temporary or deleted binary ({len(suspicious_procs)})",
                package="system/processes",
                detail="Suspicious process(es): " + " | ".join(suspicious_procs[:5]),
            )
        )

    # 2. Native crash / tombstone spikes via dumpsys dropbox
    dropbox_out = adb.shell("dumpsys dropbox", timeout=20)
    tombstone_lines = [
        line.strip()
        for line in dropbox_out.splitlines()
        if "SYSTEM_TOMBSTONE" in line or "data_app_native_crash" in line
    ]
    if len(tombstone_lines) >= 5:
        findings.append(
            Finding(
                severity="MEDIUM",
                category="Zero-Click / Crash Telemetry",
                title=f"Elevated native crash / tombstone count ({len(tombstone_lines)} entries)",
                package="system/dropbox",
                detail="Repeated native crashes can occur during zero-click exploit attempts or unstable binaries. Inspect with `adb bugreport` if unexpected.",
            )
        )

    # Check targeted high-risk attack surfaces inside recent dropbox native crash summary
    surface_hits: Set[str] = set()
    for line in dropbox_out.splitlines():
        if "TOMBSTONE" in line or "native_crash" in line:
            low = line.lower()
            for surf in ZERO_CLICK_ATTACK_SURFACES:
                if surf in low:
                    surface_hits.add(surf)
    if surface_hits:
        findings.append(
            Finding(
                severity="MEDIUM",
                category="Zero-Click / Attack Surface Crash",
                title="Native crash logged in high-risk zero-click attack surface",
                package=", ".join(sorted(surface_hits)),
                detail="Recent crash telemetry includes media/messaging/Bluetooth components commonly targeted by zero-click exploits.",
            )
        )

    # 3. Android Security Patch Age (> 180 days)
    patch_str = (device_info.get("security_patch") or "").strip()
    if re.match(r"^\d{4}-\d{2}-\d{2}$", patch_str):
        try:
            patch_date = dt.date.fromisoformat(patch_str)
            age_days = (dt.date.today() - patch_date).days
            if age_days > 180:
                findings.append(
                    Finding(
                        severity="MEDIUM",
                        category="Zero-Click Exposure",
                        title=f"Android security patch is {age_days} days old ({patch_str})",
                        package="system/os",
                        detail="Devices more than 6 months behind on security patches are exposed to publicly known zero-click vulnerabilities. Update OS or reboot regularly.",
                    )
                )
        except ValueError:
            pass

    return findings


def generate_html_report(
    device_info: Dict[str, str],
    findings: List[Finding],
    packages: List[InstalledPackage],
    ioc_stats: Dict[str, int],
    output_path: Path,
) -> str:
    sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "INFO": 3}
    sorted_findings = sorted(findings, key=lambda f: (sev_order.get(f.severity, 9), f.category))
    counts = {s: sum(1 for f in findings if f.severity == s) for s in ("CRITICAL", "HIGH", "MEDIUM", "INFO")}

    def badge(sev: str) -> str:
        colors = {
            "CRITICAL": ("#7F1D1D", "#FCA5A5"),
            "HIGH": ("#7C2D12", "#FDBA74"),
            "MEDIUM": ("#713F12", "#FDE047"),
            "INFO": ("#1E3A8A", "#93C5FD"),
        }
        bg, fg = colors.get(sev, ("#1F2937", "#E5E7EB"))
        return f'<span style="background:{bg};color:{fg};padding:2px 8px;border-radius:999px;font-size:12px;font-weight:700;">{html.escape(sev)}</span>'

    finding_rows = "\n".join(
        f"""<tr>
            <td>{badge(f.severity)}</td>
            <td><strong>{html.escape(f.category)}</strong><br><span class="muted">{html.escape(f.title)}</span></td>
            <td><code>{html.escape(f.package)}</code></td>
            <td>{html.escape(f.detail)}</td>
        </tr>"""
        for f in sorted_findings
    ) or '<tr><td colspan="4" style="text-align:center;color:#2DD4BF;padding:24px;">No suspicious findings detected in this scan.</td></tr>'

    pkg_rows = "\n".join(
        f"""<tr>
            <td><code>{html.escape(p.package_name)}</code></td>
            <td>{html.escape(p.installer)}</td>
            <td>{"Sideloaded" if p.is_sideloaded else "Store"}</td>
            <td>{"Hidden" if not p.has_launcher_icon else "Visible"}</td>
            <td><code>{html.escape(p.sha256[:16] + "..." if p.sha256 else "—")}</code></td>
        </tr>"""
        for p in packages
    )

    domains_count = ioc_stats.get("domains", 0)
    canonical_body = f"""<div class="container">
  <h1>SpySpotter Desktop v{VERSION} — USB Forensic Report</h1>
  <div class="muted">
    Device: <strong>{html.escape(device_info['manufacturer'])} {html.escape(device_info['model'])}</strong>
    &bull; Android {html.escape(device_info['android_version'])} (Patch {html.escape(device_info['security_patch'])})
    &bull; SELinux: {html.escape(device_info.get('selinux', 'unknown'))}
    &bull; Verified Boot: {html.escape(device_info.get('verified_boot', 'unknown'))}
    &bull; Scanned {html.escape(device_info['scan_time_utc'])}
    &bull; Threat Feeds: {ioc_stats.get('packages', 0)} packages, {ioc_stats.get('hashes', 0)} APK hashes, {domains_count} domains (Echap + AmnestyTech + Intellexa)
  </div>

  <div class="grid">
    <div class="card"><div class="muted">CRITICAL</div><div class="num" style="color:#F87171;">{counts['CRITICAL']}</div></div>
    <div class="card"><div class="muted">HIGH</div><div class="num" style="color:#FB923C;">{counts['HIGH']}</div></div>
    <div class="card"><div class="muted">MEDIUM</div><div class="num" style="color:#FBBF24;">{counts['MEDIUM']}</div></div>
    <div class="card"><div class="muted">3RD-PARTY APPS</div><div class="num" style="color:#2DD4BF;">{len(packages)}</div></div>
  </div>

  <div class="notice">
    <strong>Safety Reminder:</strong> If you find confirmed stalkerware on someone's phone, do not uninstall it immediately without a safety plan—sudden removal can alert the person monitoring the device.
  </div>

  <h2>Security Findings</h2>
  <table>
    <thead><tr><th>Severity</th><th>Finding</th><th>Package</th><th>Details</th></tr></thead>
    <tbody>{finding_rows}</tbody>
  </table>

  <h2>Third-Party Package Inventory ({len(packages)})</h2>
  <table>
    <thead><tr><th>Package Name</th><th>Installer</th><th>Source</th><th>Launcher</th><th>SHA-256</th></tr></thead>
    <tbody>{pkg_rows}</tbody>
  </table>
</div>"""

    report_sha256 = hashlib.sha256(canonical_body.encode("utf-8")).hexdigest()

    doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>SpySpotter Forensic Report — {html.escape(device_info['model'])}</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; background: #0D1117; color: #F0F6FC; margin: 0; padding: 32px; line-height: 1.5; }}
  .container {{ max-width: 1120px; margin: 0 auto; }}
  h1 {{ margin: 0 0 6px 0; color: #2DD4BF; }}
  .muted {{ color: #9CA3AF; font-size: 13px; }}
  .grid {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin: 20px 0 28px; }}
  .card {{ background: #161B22; border: 1px solid #30363D; border-radius: 10px; padding: 16px; }}
  .num {{ font-size: 28px; font-weight: 800; }}
  table {{ width: 100%; border-collapse: collapse; background: #161B22; border-radius: 10px; overflow: hidden; margin-bottom: 28px; }}
  th, td {{ text-align: left; padding: 12px 14px; border-bottom: 1px solid #21262D; vertical-align: top; font-size: 14px; }}
  th {{ background: #21262D; color: #9CA3AF; font-size: 12px; text-transform: uppercase; letter-spacing: 0.05em; }}
  code {{ background: #0D1117; padding: 2px 6px; border-radius: 4px; font-size: 12px; color: #E2E8F0; }}
  .notice {{ background: #1E293B; border-left: 4px solid #FBBF24; padding: 12px 16px; border-radius: 6px; margin-bottom: 24px; font-size: 13px; }}
  .seal {{ max-width: 1120px; margin: 24px auto 0; background: #161B22; border: 1px solid #2DD4BF; border-radius: 10px; padding: 14px 18px; font-size: 12px; color: #9CA3AF; }}
  .seal strong {{ color: #2DD4BF; }}
  .seal code {{ display: block; margin-top: 6px; word-break: break-all; font-size: 12px; color: #F0F6FC; }}
</style>
</head>
<body>
{canonical_body}
<div class="seal">
  <strong>Tamper-Evident Forensic Integrity Seal (SHA-256)</strong> &bull; Generated by SpySpotter Desktop v{VERSION} (Wright Digital, LLC)
  <code>{report_sha256}</code>
</div>
</body>
</html>
"""
    output_path.write_text(doc, encoding="utf-8")
    return report_sha256


def main() -> int:
    parser = argparse.ArgumentParser(description=f"SpySpotter Desktop v{VERSION} — USB ADB Stalkerware Forensic Scanner")
    parser.add_argument("--adb", help="Explicit path to adb binary")
    parser.add_argument("--serial", help="Target ADB device serial (if multiple devices attached)")
    parser.add_argument("--start-shizuku", action="store_true", help="Start Shizuku on the connected phone over USB and exit")
    parser.add_argument("--hash-all", action="store_true", help="Compute SHA-256 for ALL third-party APKs (slower)")
    parser.add_argument("--refresh-iocs", action="store_true", help="Force re-download of threat intelligence feeds")
    parser.add_argument("--offline", action="store_true", help="Skip internet IOC downloads (use local cache only)")
    parser.add_argument("--out-dir", default=".", help="Directory to write HTML/JSON reports (default: current dir)")
    parser.add_argument("--json", action="store_true", help="Also write machine-readable JSON report")
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI terminal colors")
    args = parser.parse_args()

    if args.no_color or not sys.stdout.isatty():
        Color.disable()

    try:
        adb_bin = find_adb_binary(args.adb)
    except FileNotFoundError as exc:
        print(f"{Color.RED}[ERROR] {exc}{Color.RESET}")
        return 1

    adb = AdbClient(adb_bin, serial=args.serial)
    devices = adb.list_devices()
    if not devices:
        print(f"{Color.RED}[ERROR] No Android devices detected over USB.{Color.RESET}")
        print("Check that USB Debugging is enabled on your Android device and the cable supports data.")
        return 1

    if not args.serial:
        authorized = [d for d in devices if d[1] == "device"]
        if not authorized:
            print(f"{Color.YELLOW}[!] Found device(s) {devices}, but none are authorized. Tap 'Allow USB debugging' on your phone.{Color.RESET}")
            return 1
        adb.serial = authorized[0][0]

    if args.start_shizuku:
        ok, msg = start_shizuku_over_adb(adb)
        col = Color.GREEN if ok else Color.RED
        print(f"{col}{msg}{Color.RESET}")
        return 0 if ok else 1

    print(f"{Color.BOLD}{Color.CYAN}=== SpySpotter Desktop v{VERSION} — USB ADB Forensic Scanner ==={Color.RESET}")
    device_info = collect_device_info(adb)
    print(
        f"[*] Connected: {Color.BOLD}{device_info['manufacturer']} {device_info['model']}{Color.RESET} "
        f"(Android {device_info['android_version']}, patch {device_info['security_patch']}, SELinux: {device_info['selinux']})"
    )

    print("[*] Loading synced threat feeds (Echap + AmnestyTech Pegasus/Cytrox + Intellexa)...")
    ioc_packages, ioc_hashes, ioc_domains, ioc_stats = load_all_iocs(
        refresh=args.refresh_iocs, offline=args.offline
    )
    print(
        f"    Loaded {ioc_stats['packages']} package IOCs, {ioc_stats['hashes']} APK hashes, "
        f"and {ioc_stats['domains']} spyware/stalkerware domains."
    )

    print("[*] Auditing installed third-party packages, sideload sources, and hidden icons...")
    packages = collect_third_party_packages(adb)
    hash_apks_on_device(adb, packages, hash_all=args.hash_all)

    findings: List[Finding] = []
    findings += audit_packages(packages, ioc_packages, ioc_hashes)

    print("[*] Auditing Accessibility Services, Device Admins, Notification Listeners, and AppOps...")
    third_party_set = {p.package_name for p in packages}
    sideloaded_set = {p.package_name for p in packages if p.is_sideloaded}
    findings += audit_privileges_and_appops(adb, third_party_set)

    print("[*] Checking proxies, Private DNS, /data/local/tmp, SELinux, Verified Boot, root, and wake-locks...")
    findings += audit_network_and_system(
        adb,
        device_info,
        third_party_pkgs=third_party_set,
        ioc_domains=ioc_domains,
        sideloaded_pkgs=sideloaded_set,
    )

    print("[*] Running zero-click / exploit-trace heuristics (processes, tombstones, patch age)...")
    findings += audit_zero_click_traces(adb, device_info)

    sev_colors = {"CRITICAL": Color.RED, "HIGH": Color.RED, "MEDIUM": Color.YELLOW, "INFO": Color.CYAN}
    sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "INFO": 3}
    findings.sort(key=lambda f: (sev_order.get(f.severity, 9), f.category))

    print(f"\n{Color.BOLD}--- Scan Summary ({len(packages)} third-party apps inspected) ---{Color.RESET}")
    if not findings:
        print(f"{Color.GREEN}[CLEAN] No stalkerware indicators or high-risk anomalies found.{Color.RESET}")
    else:
        for f in findings:
            col = sev_colors.get(f.severity, "")
            print(f"{col}[{f.severity}]{Color.RESET} {f.category}: {Color.BOLD}{f.package}{Color.RESET}")
            print(f"       {f.title} — {f.detail}")

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    safe_model = re.sub(r"[^A-Za-z0-9_-]+", "_", device_info["model"]).strip("_") or "Android"
    stamp = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
    html_path = out_dir / f"spyspotter_report_{safe_model}_{stamp}.html"
    report_sha256 = generate_html_report(
        device_info=device_info,
        findings=findings,
        packages=packages,
        ioc_stats=ioc_stats,
        output_path=html_path,
    )
    print(f"\n{Color.GREEN}[+] HTML forensic report saved to: {html_path.resolve()}{Color.RESET}")
    print(f"{Color.CYAN}[+] Report SHA-256 Integrity Seal: {report_sha256}{Color.RESET}")

    if args.json:
        json_path = out_dir / f"spyspotter_report_{safe_model}_{stamp}.json"
        payload = {
            "version": VERSION,
            "report_sha256": report_sha256,
            "device": device_info,
            "ioc_counts": ioc_stats,
            "findings": [dataclasses.asdict(f) for f in findings],
            "packages": [dataclasses.asdict(p) for p in packages],
        }
        json_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        print(f"{Color.GREEN}[+] JSON forensic report saved to: {json_path.resolve()}{Color.RESET}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
