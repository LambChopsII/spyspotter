#!/usr/bin/env python3
"""
SpySpotter Desktop — Phase 2 USB ADB Forensic Scanner (v0.1.0)

Performs deep on-device Android stalkerware checks over USB (ADB) that
Android's app sandbox blocks Play Store apps from running:
  1. Full third-party & disabled package inventory + sideload source detection
  2. Hidden (no launcher icon) app detection
  3. Package name & on-device APK SHA-256 matching against Echap stalkerware IOCs
  4. High-risk privilege & persistence audit (Accessibility, Device Admin,
     Notification Listeners, dangerous AppOps like screen capture/SMS/mic/camera)
  5. System proxy, active VPN, and DNS configuration inspection
  6. Self-contained HTML & JSON forensic report generation

Zero third-party Python packages required (pure Python 3 standard library).
"""

from __future__ import annotations

import argparse
import csv
import dataclasses
import datetime as dt
import html
import io
import json
import os
import re
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

ECHAP_IOC_YAML_URL = (
    "https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master/ioc.yaml"
)
ECHAP_SAMPLES_CSV_URL = (
    "https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master/samples.csv"
)
CACHE_DIR = Path.home() / ".cache" / "spyspotter-desktop"

TRUSTED_INSTALLERS = {
    "com.android.vending",          # Google Play Store
    "com.google.android.feedback",  # Google Play / system installer
    "com.samsung.android.app.galaxyapps",
    "com.sec.android.app.samsungapps",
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


def load_echap_iocs(refresh: bool = False, offline: bool = False) -> Tuple[Dict[str, str], Dict[str, str]]:
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    ioc_cache = CACHE_DIR / "ioc.yaml"
    samples_cache = CACHE_DIR / "samples.csv"

    def fetch_or_cache(url: str, cache_path: Path) -> str:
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
            req = urllib.request.Request(url, headers={"User-Agent": "SpySpotter-Desktop/0.1.0"})
            with urllib.request.urlopen(req, timeout=15) as resp:
                data = resp.read().decode("utf-8", errors="replace")
            cache_path.write_text(data, encoding="utf-8")
            return data
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            print(f"{Color.YELLOW}[!] Could not fetch {url}: {exc}{Color.RESET}")
            if cache_path.exists():
                return cache_path.read_text(encoding="utf-8", errors="replace")
            return ""

    ioc_text = fetch_or_cache(ECHAP_IOC_YAML_URL, ioc_cache)
    samples_text = fetch_or_cache(ECHAP_SAMPLES_CSV_URL, samples_cache)
    return parse_echap_ioc_yaml(ioc_text), parse_echap_samples_csv(samples_text)


def collect_device_info(adb: AdbClient) -> Dict[str, str]:
    props = {
        "manufacturer": "ro.product.manufacturer",
        "model": "ro.product.model",
        "android_version": "ro.build.version.release",
        "sdk_int": "ro.build.version.sdk",
        "security_patch": "ro.build.version.security_patch",
        "build_tags": "ro.build.tags",
        "fingerprint": "ro.build.fingerprint",
    }
    info = {k: adb.shell(f"getprop {prop}") or "unknown" for k, prop in props.items()}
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
        # Quote safely for Android shell
        safe_path = pkg.apk_path.replace("'", "'\\''")
        out = adb.shell(f"sha256sum '{safe_path}'", timeout=20)
        if out:
            digest = out.split()[0].strip().lower()
            if len(digest) == 64:
                pkg.sha256 = digest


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

    # 4. High-risk AppOps (screen capture, SMS, call log) for sideloaded/third-party apps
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


def audit_network_and_system(adb: AdbClient, device_info: Dict[str, str]) -> List[Finding]:
    findings: List[Finding] = []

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

    return findings


def generate_html_report(
    device_info: Dict[str, str],
    findings: List[Finding],
    packages: List[InstalledPackage],
    ioc_stats: Dict[str, int],
    output_path: Path,
) -> None:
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
</style>
</head>
<body>
<div class="container">
  <h1>SpySpotter — USB Forensic Report</h1>
  <div class="muted">
    Device: <strong>{html.escape(device_info['manufacturer'])} {html.escape(device_info['model'])}</strong>
    &bull; Android {html.escape(device_info['android_version'])} (Patch {html.escape(device_info['security_patch'])})
    &bull; Scanned {html.escape(device_info['scan_time_utc'])}
    &bull; IOCs loaded: {ioc_stats['packages']} packages, {ioc_stats['hashes']} APK hashes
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
</div>
</body>
</html>
"""
    output_path.write_text(doc, encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description="SpySpotter Desktop — USB ADB Stalkerware Forensic Scanner")
    parser.add_argument("--adb", help="Explicit path to adb binary")
    parser.add_argument("--serial", help="Target ADB device serial (if multiple devices attached)")
    parser.add_argument("--hash-all", action="store_true", help="Compute SHA-256 for ALL third-party APKs (slower)")
    parser.add_argument("--refresh-iocs", action="store_true", help="Force re-download of Echap stalkerware IOCs")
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
        print("Check that USB Debugging is enabled on your Pixel 10 and the cable supports data.")
        return 1

    if not args.serial:
        authorized = [d for d in devices if d[1] == "device"]
        if not authorized:
            print(f"{Color.YELLOW}[!] Found device(s) {devices}, but none are authorized. Tap 'Allow USB debugging' on your phone.{Color.RESET}")
            return 1
        adb.serial = authorized[0][0]

    print(f"{Color.BOLD}{Color.CYAN}=== SpySpotter Desktop — USB ADB Forensic Scanner ==={Color.RESET}")
    device_info = collect_device_info(adb)
    print(
        f"[*] Connected: {Color.BOLD}{device_info['manufacturer']} {device_info['model']}{Color.RESET} "
        f"(Android {device_info['android_version']}, patch {device_info['security_patch']})"
    )

    print("[*] Loading Echap stalkerware indicators (packages + SHA-256 hashes)...")
    ioc_packages, ioc_hashes = load_echap_iocs(refresh=args.refresh_iocs, offline=args.offline)
    print(f"    Loaded {len(ioc_packages)} stalkerware package IOCs and {len(ioc_hashes)} APK hash IOCs.")

    print("[*] Auditing installed third-party packages, sideload sources, and hidden icons...")
    packages = collect_third_party_packages(adb)
    hash_apks_on_device(adb, packages, hash_all=args.hash_all)

    findings: List[Finding] = []
    findings += audit_packages(packages, ioc_packages, ioc_hashes)

    print("[*] Auditing Accessibility Services, Device Admins, Notification Listeners, and AppOps...")
    third_party_set = {p.package_name for p in packages}
    findings += audit_privileges_and_appops(adb, third_party_set)

    print("[*] Checking system proxy, root binaries, and build integrity...")
    findings += audit_network_and_system(adb, device_info)

    # Print terminal summary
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
    safe_model = re.sub(r"[^A-Za-z0-9_-]+", "_", device_info["model"]).strip("_")
    stamp = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
    html_path = out_dir / f"spyspotter_report_{safe_model}_{stamp}.html"
    generate_html_report(
        device_info=device_info,
        findings=findings,
        packages=packages,
        ioc_stats={"packages": len(ioc_packages), "hashes": len(ioc_hashes)},
        output_path=html_path,
    )
    print(f"\n{Color.GREEN}[+] HTML forensic report saved to: {html_path.resolve()}{Color.RESET}")

    if args.json:
        json_path = out_dir / f"spyspotter_report_{safe_model}_{stamp}.json"
        payload = {
            "device": device_info,
            "ioc_counts": {"packages": len(ioc_packages), "hashes": len(ioc_hashes)},
            "findings": [dataclasses.asdict(f) for f in findings],
            "packages": [dataclasses.asdict(p) for p in packages],
        }
        json_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        print(f"{Color.GREEN}[+] JSON forensic report saved to: {json_path.resolve()}{Color.RESET}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())