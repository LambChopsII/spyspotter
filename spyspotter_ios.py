#!/usr/bin/env python3
"""
SpySpotter Desktop — iPhone (iOS) Backup Forensic Scanner (v1.2.0)

Scans local iPhone/iPad backups (created via Finder, iTunes, Apple Devices,
or Linux 'idevicebackup2') for stalkerware and mercenary spyware indicators:
  1. Configuration Profiles & MDM (Mobile Device Management, root certs, proxies, VPNs)
  2. Installed iOS App Bundle IDs matched against Echap stalkerware IOCs
  3. Safari browsing history (History.db) & SMS/iMessage links (sms.db) matched
     against synced multi-feed spyware/stalkerware C2 domains:
       - Echap Stalkerware Indicators (generated/hosts_full)
       - AmnestyTech Pegasus (pegasus.stix2) & Cytrox/Predator (cytrox.stix2)
       - Intellexa Predator IOC Blocklist
  4. Jailbreak / persistence artifact checks in Manifest.db
  5. Tamper-evident SHA-256 HTML & JSON forensic report generation

Zero third-party Python packages required for unencrypted local backups
(pure Python 3 standard library: plistlib, sqlite3, urllib, hashlib, html, json).
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime as dt
import hashlib
import html
import json
import os
import plistlib
import re
import sqlite3
import sys
import tarfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

VERSION = "1.2.0"

ECHAP_IOC_YAML_URL = (
    "https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master/ioc.yaml"
)
ECHAP_HOSTS_URL = (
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

SUSPICIOUS_PROFILE_PAYLOADS = {
    "com.apple.mdm": (
        "CRITICAL",
        "Mobile Device Management (MDM) Profile",
        "Grants remote administrative control over the iPhone (app installs, tracking, lock/wipe, and policy overrides).",
    ),
    "com.apple.security.root": (
        "HIGH",
        "Custom Root Certificate Installed",
        "Allows an external server or proxy to decrypt and intercept HTTPS traffic on the iPhone.",
    ),
    "com.apple.security.pkcs1": (
        "HIGH",
        "Custom Certificate Profile",
        "Installs a custom certificate that can be used for TLS interception or covert authentication.",
    ),
    "com.apple.proxy.http.global": (
        "HIGH",
        "Global HTTP Proxy Profile",
        "Routes the iPhone's web traffic through an external proxy server.",
    ),
    "com.apple.vpn.managed": (
        "MEDIUM",
        "Managed VPN Profile",
        "Configures a managed VPN tunnel—verify you intentionally installed this.",
    ),
    "com.apple.dnsSettings.managed": (
        "MEDIUM",
        "Managed DNS Profile",
        "Overrides system DNS resolution—verify you intentionally installed this.",
    ),
    "com.apple.webClip.managed": (
        "MEDIUM",
        "Managed Web Clip",
        "Adds a profile-managed home screen shortcut that can mimic a native app.",
    ),
}

JAILBREAK_PATH_KEYWORDS = (
    "cydia",
    "sileo",
    "zebra",
    "frida",
    "mobilesubstrate",
    "openssh",
    "checkra1n",
    "unc0ver",
)


@dataclasses.dataclass
class IosFinding:
    severity: str  # CRITICAL, HIGH, MEDIUM, INFO
    category: str
    title: str
    artifact: str
    detail: str


class Color:
    RESET = "\033[0m"
    BOLD = "\033[1m"
    RED = "\033[91m"
    YELLOW = "\033[93m"
    CYAN = "\033[96m"
    GREEN = "\033[92m"

    @classmethod
    def disable(cls) -> None:
        cls.RESET = cls.BOLD = cls.RED = cls.YELLOW = cls.CYAN = cls.GREEN = ""


def parse_echap_ioc_yaml(yaml_text: str) -> Dict[str, str]:
    """Extracts lowercase package/bundle IDs -> stalkerware family name."""
    bundle_to_family: Dict[str, str] = {}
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

        if stripped in ("packages:", "ios_packages:", "bundle_ids:"):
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
                    bundle_to_family[pkg] = current_name

    return bundle_to_family


def parse_hosts_domains(hosts_text: str) -> Set[str]:
    """Parses hosts-format blocklists into a normalized set of C2 domains."""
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


def load_echap_iocs(refresh: bool = False, offline: bool = False) -> Tuple[Dict[str, str], Set[str]]:
    """
    Loads merged multi-feed iOS threat intelligence:
      - Echap Stalkerware Indicators (ioc.yaml + hosts_full)
      - AmnestyTech Pegasus (pegasus.stix2) & Cytrox/Predator (cytrox.stix2)
      - Intellexa Predator IOC Blocklist
    """
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    ioc_cache = CACHE_DIR / "ioc.yaml"
    hosts_cache = CACHE_DIR / "hosts_full"
    pegasus_cache = CACHE_DIR / "pegasus.stix2"
    cytrox_cache = CACHE_DIR / "cytrox.stix2"
    intellexa_cache = CACHE_DIR / "intellexa_hosts"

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
            req = urllib.request.Request(url, headers={"User-Agent": f"SpySpotter-iOS-Desktop/{VERSION}"})
            with urllib.request.urlopen(req, timeout=15) as resp:
                data = resp.read().decode("utf-8", errors="replace")
            cache_path.write_text(data, encoding="utf-8")
            return data
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            print(f"{Color.YELLOW}[!] Could not fetch {url}: {exc}{Color.RESET}")
            if cache_path.exists():
                return cache_path.read_text(encoding="utf-8", errors="replace")
            return ""

    bundles = parse_echap_ioc_yaml(fetch_or_cache(ECHAP_IOC_YAML_URL, ioc_cache))
    domains = (
        parse_hosts_domains(fetch_or_cache(ECHAP_HOSTS_URL, hosts_cache))
        | parse_stix2_domains(fetch_or_cache(AMNESTY_PEGASUS_STIX2_URL, pegasus_cache))
        | parse_stix2_domains(fetch_or_cache(AMNESTY_CYTROX_STIX2_URL, cytrox_cache))
        | parse_hosts_domains(fetch_or_cache(INTELLEXA_HOSTS_URL, intellexa_cache))
    )
    return bundles, domains


def match_domain(host: str, domain_set: Set[str]) -> Optional[str]:
    host = host.strip().rstrip(".").lower()
    if not host:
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


def resolve_backup_file(backup_dir: Path, file_id: str) -> Optional[Path]:
    nested = backup_dir / file_id[:2] / file_id
    if nested.is_file():
        return nested
    flat = backup_dir / file_id
    if flat.is_file():
        return flat
    return None


def read_backup_metadata(backup_dir: Path) -> Tuple[Dict[str, Any], bool]:
    info_path = backup_dir / "Info.plist"
    manifest_plist_path = backup_dir / "Manifest.plist"

    info: Dict[str, Any] = {}
    if info_path.is_file():
        with info_path.open("rb") as fh:
            info = plistlib.load(fh)

    is_encrypted = False
    if manifest_plist_path.is_file():
        with manifest_plist_path.open("rb") as fh:
            mp = plistlib.load(fh)
            is_encrypted = bool(mp.get("IsEncrypted", False))

    device_meta = {
        "device_name": str(info.get("Device Name", "Unknown iPhone")),
        "product_type": str(info.get("Product Type", "unknown")),
        "ios_version": str(info.get("Product Version", "unknown")),
        "build_version": str(info.get("Build Version", "unknown")),
        "udid": str(info.get("Unique Identifier", backup_dir.name)),
        "last_backup": str(info.get("Last Backup Date", "unknown")),
        "is_encrypted": is_encrypted,
        "installed_apps": list(info.get("Installed Applications", []) or []),
        "scan_time_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
    }
    return device_meta, is_encrypted


def query_manifest_files(backup_dir: Path) -> List[Tuple[str, str, str]]:
    manifest_db = backup_dir / "Manifest.db"
    if not manifest_db.is_file():
        raise FileNotFoundError(f"Manifest.db not found in backup folder: {backup_dir}")

    conn = sqlite3.connect(f"file:{manifest_db}?mode=ro", uri=True)
    try:
        cur = conn.execute("SELECT fileID, domain, relativePath FROM Files WHERE flags = 1")
        return [(str(r[0]), str(r[1] or ""), str(r[2] or "")) for r in cur.fetchall()]
    finally:
        conn.close()


def audit_installed_apps(
    device_meta: Dict[str, Any],
    manifest_rows: List[Tuple[str, str, str]],
    ioc_bundles: Dict[str, str],
) -> Tuple[List[str], List[IosFinding]]:
    bundles: Set[str] = set(device_meta.get("installed_apps", []))
    for _, domain, _ in manifest_rows:
        if domain.startswith("AppDomain-"):
            bundles.add(domain[len("AppDomain-") :])

    findings: List[IosFinding] = []
    for bundle in sorted(bundles):
        b_low = bundle.lower()
        if b_low in ioc_bundles:
            findings.append(
                IosFinding(
                    severity="CRITICAL",
                    category="Known Stalkerware App",
                    title=f"Matched Echap Stalkerware Indicator: {ioc_bundles[b_low]}",
                    artifact=bundle,
                    detail="Installed iOS app bundle ID matches a documented stalkerware family.",
                )
            )

    return sorted(bundles), findings


def audit_configuration_profiles_and_mdm(
    backup_dir: Path,
    manifest_rows: List[Tuple[str, str, str]],
) -> List[IosFinding]:
    findings: List[IosFinding] = []
    profile_rows = [
        (fid, dom, path)
        for fid, dom, path in manifest_rows
        if (
            "configurationprofiles" in path.lower()
            or path.lower().endswith(".mobileconfig")
            or "mdm.plist" in path.lower()
            or "managedconfiguration" in path.lower()
        )
    ]

    for fid, dom, rel_path in profile_rows:
        file_path = resolve_backup_file(backup_dir, fid)
        if not file_path:
            continue

        raw = file_path.read_bytes()
        parsed: Optional[Dict[str, Any]] = None
        try:
            obj = plistlib.loads(raw)
            if isinstance(obj, dict):
                parsed = obj
        except Exception:
            m = re.search(rb"<\?xml.*?</plist>", raw, re.DOTALL)
            if m:
                try:
                    obj = plistlib.loads(m.group(0))
                    if isinstance(obj, dict):
                        parsed = obj
                except Exception:
                    parsed = None

        if not parsed:
            if "mdm" in rel_path.lower():
                findings.append(
                    IosFinding(
                        severity="HIGH",
                        category="MDM Artifact",
                        title="MDM configuration file present in backup",
                        artifact=rel_path,
                        detail=f"Domain: {dom}. Could not parse binary wrapper; inspect Settings → General → VPN & Device Management.",
                    )
                )
            continue

        if "ServerURL" in parsed or "CheckInURL" in parsed or "Topic" in parsed:
            server = str(parsed.get("ServerURL") or parsed.get("CheckInURL") or "unknown")
            findings.append(
                IosFinding(
                    severity="CRITICAL",
                    category="Active MDM Enrollment",
                    title="iPhone is enrolled in Mobile Device Management (MDM)",
                    artifact=rel_path,
                    detail=f"MDM Server: {server}. On a personal iPhone, MDM can allow remote monitoring and configuration.",
                )
            )

        payloads = parsed.get("PayloadContent")
        if isinstance(payloads, list):
            org = str(parsed.get("PayloadOrganization") or "Unknown Organization")
            disp = str(parsed.get("PayloadDisplayName") or rel_path)
            for payload in payloads:
                if not isinstance(payload, dict):
                    continue
                p_type = str(payload.get("PayloadType") or "")
                if p_type in SUSPICIOUS_PROFILE_PAYLOADS:
                    sev, title, desc = SUSPICIOUS_PROFILE_PAYLOADS[p_type]
                    findings.append(
                        IosFinding(
                            severity=sev,
                            category="Configuration Profile",
                            title=f"{title} ({disp})",
                            artifact=rel_path,
                            detail=f"Organization: {org} | PayloadType: {p_type}. {desc}",
                        )
                    )

    return findings


def audit_safari_and_sms_domains(
    backup_dir: Path,
    manifest_rows: List[Tuple[str, str, str]],
    ioc_domains: Set[str],
) -> List[IosFinding]:
    if not ioc_domains:
        return []
    findings: List[IosFinding] = []
    seen_hits: Set[Tuple[str, str]] = set()
    url_regex = re.compile(r"https?://([A-Za-z0-9.-]+\.[A-Za-z]{2,})")

    for fid, dom, rel_path in manifest_rows:
        low_path = rel_path.lower()
        if low_path.endswith("library/safari/history.db"):
            db_path = resolve_backup_file(backup_dir, fid)
            if not db_path:
                continue
            try:
                conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
                try:
                    for (url,) in conn.execute("SELECT url FROM history_items WHERE url IS NOT NULL"):
                        host = urllib.parse.urlparse(str(url)).hostname or ""
                        matched = match_domain(host, ioc_domains)
                        if matched and ("safari", matched) not in seen_hits:
                            seen_hits.add(("safari", matched))
                            findings.append(
                                IosFinding(
                                    severity="CRITICAL",
                                    category="Safari Spyware/Stalkerware Domain",
                                    title=f"Safari visited known spyware/stalkerware domain: {matched}",
                                    artifact="Library/Safari/History.db",
                                    detail=f"Matched URL: {str(url)[:180]}",
                                )
                            )
                finally:
                    conn.close()
            except sqlite3.Error:
                pass

        elif low_path.endswith("library/sms/sms.db"):
            db_path = resolve_backup_file(backup_dir, fid)
            if not db_path:
                continue
            try:
                conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
                try:
                    for (text,) in conn.execute("SELECT text FROM message WHERE text IS NOT NULL"):
                        for host in url_regex.findall(str(text)):
                            matched = match_domain(host, ioc_domains)
                            if matched and ("sms", matched) not in seen_hits:
                                seen_hits.add(("sms", matched))
                                findings.append(
                                    IosFinding(
                                        severity="HIGH",
                                        category="SMS/iMessage Spyware/Stalkerware Link",
                                        title=f"Message contained spyware/stalkerware domain: {matched}",
                                        artifact="Library/SMS/sms.db",
                                        detail="A text message linked to a known spyware or stalkerware domain.",
                                    )
                                )
                finally:
                    conn.close()
            except sqlite3.Error:
                pass

    return findings


def audit_jailbreak_artifacts(manifest_rows: List[Tuple[str, str, str]]) -> List[IosFinding]:
    findings: List[IosFinding] = []
    seen_kw: Set[str] = set()
    for _, dom, rel_path in manifest_rows:
        combined = f"{dom}/{rel_path}".lower()
        for kw in JAILBREAK_PATH_KEYWORDS:
            if kw in combined and kw not in seen_kw:
                seen_kw.add(kw)
                findings.append(
                    IosFinding(
                        severity="HIGH",
                        category="Jailbreak Artifact",
                        title=f"Possible jailbreak artifact detected ('{kw}')",
                        artifact=rel_path or dom,
                        detail="Jailbroken iPhones bypass Apple's app sandbox and allow persistent covert spyware.",
                    )
                )
    return findings


def generate_html_report(
    device_meta: Dict[str, Any],
    findings: List[IosFinding],
    installed_bundles: List[str],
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
            <td><code>{html.escape(f.artifact)}</code></td>
            <td>{html.escape(f.detail)}</td>
        </tr>"""
        for f in sorted_findings
    ) or '<tr><td colspan="4" style="text-align:center;color:#2DD4BF;padding:24px;">No stalkerware indicators, suspicious MDM profiles, or jailbreak artifacts detected.</td></tr>'

    bundle_rows = "\n".join(
        f"<tr><td><code>{html.escape(b)}</code></td></tr>" for b in installed_bundles
    ) or '<tr><td class="muted">No third-party app bundle IDs listed in backup metadata.</td></tr>'

    canonical_body = f"""<div class="container">
  <h1>SpySpotter Desktop v{VERSION} — iOS Backup Forensic Report</h1>
  <div class="muted">
    Device: <strong>{html.escape(device_meta['device_name'])}</strong> ({html.escape(device_meta['product_type'])})
    &bull; iOS {html.escape(device_meta['ios_version'])}
    &bull; Scanned {html.escape(device_meta['scan_time_utc'])}
    &bull; Threat Feeds: {ioc_stats['bundles']} bundle IDs, {ioc_stats['domains']} spyware/stalkerware domains (Echap + AmnestyTech + Intellexa)
  </div>

  <div class="grid">
    <div class="card"><div class="muted">CRITICAL</div><div class="num" style="color:#F87171;">{counts['CRITICAL']}</div></div>
    <div class="card"><div class="muted">HIGH</div><div class="num" style="color:#FB923C;">{counts['HIGH']}</div></div>
    <div class="card"><div class="muted">MEDIUM</div><div class="num" style="color:#FBBF24;">{counts['MEDIUM']}</div></div>
    <div class="card"><div class="muted">APPS INSPECTED</div><div class="num" style="color:#2DD4BF;">{len(installed_bundles)}</div></div>
  </div>

  <div class="notice">
    <strong>iPhone Safety Tip:</strong> Also run Apple's built-in <em>Settings → Privacy &amp; Security → Safety Check</em> to review Apple ID devices, Find My location sharing, and shared iCloud albums.
  </div>

  <h2>Security Findings</h2>
  <table>
    <thead><tr><th>Severity</th><th>Finding</th><th>Artifact</th><th>Details</th></tr></thead>
    <tbody>{finding_rows}</tbody>
  </table>

  <h2>Installed iOS App Bundle IDs ({len(installed_bundles)})</h2>
  <table>
    <thead><tr><th>Bundle Identifier</th></tr></thead>
    <tbody>{bundle_rows}</tbody>
  </table>
</div>"""

    report_sha256 = hashlib.sha256(canonical_body.encode("utf-8")).hexdigest()

    doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>SpySpotter iOS Backup Report — {html.escape(device_meta['device_name'])}</title>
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



# Standard Apple iOS executable path prefixes (processes outside these in Shutdown.log are suspicious)
SAFE_IOS_PATH_PREFIXES = (
    "/system/",
    "/usr/",
    "/bin/",
    "/sbin/",
    "/applications/",
    "/developer/",
    "/private/preboot/",
    "/private/var/containers/bundle/application/",
    "/var/containers/bundle/application/",
    "/private/var/staged_system_apps/",
)

SUSPICIOUS_IOS_PATH_PREFIXES = (
    "/private/var/tmp/",
    "/var/tmp/",
    "/tmp/",
    "/private/var/db/",
    "/private/var/mobile/library/caches/",
    "/private/var/mobile/media/",
)


def audit_shutdown_log_text(log_text: str, source_name: str = "Shutdown.log") -> List[IosFinding]:
    """
    Analyzes iOS Shutdown.log (from sysdiagnose) for Pegasus / Triangulation-style
    zero-click persistence anomalies (processes running from /private/var/tmp, /private/var/db, etc.).
    """
    findings: List[IosFinding] = []
    seen_paths: Set[str] = set()

    # Match lines like: "remaining client pid: 1234 (/private/var/tmp/xyz)" or "Path: /private/var/tmp/..."
    path_regex = re.compile(r"(/[A-Za-z0-9_./+-]{4,})")
    for line in log_text.splitlines():
        low_line = line.lower()
        if not any(kw in low_line for kw in ("pid", "client", "path", "process", "sigterm", "sigkill", "/var/tmp", "/tmp/")):
            continue
        for raw_path in path_regex.findall(line):
            low_path = raw_path.lower()
            if low_path in seen_paths:
                continue
            if any(low_path.startswith(bad) for bad in SUSPICIOUS_IOS_PATH_PREFIXES):
                seen_paths.add(low_path)
                findings.append(
                    IosFinding(
                        severity="CRITICAL",
                        category="Zero-Click / Shutdown.log Anomaly",
                        title=f"Suspicious non-standard process path in Shutdown.log: {raw_path}",
                        artifact=source_name,
                        detail="Processes executing from temporary or /var/db paths during iOS shutdown are a documented indicator of Pegasus / Triangulation zero-click spyware.",
                    )
                )
    return findings


def scan_ios_sysdiagnose(
    target_path: Path,
    refresh_iocs: bool = False,
    offline: bool = False,
) -> Tuple[Dict[str, Any], List[IosFinding], List[str], Dict[str, int]]:
    """
    Scans an Apple iOS sysdiagnose archive (.tar.gz / .tgz) or extracted sysdiagnose folder
    for Shutdown.log zero-click anomalies and merged spyware IOC domain hits.
    """
    ioc_bundles, ioc_domains = load_echap_iocs(refresh=refresh_iocs, offline=offline)
    findings: List[IosFinding] = []
    inspected_files: List[str] = []
    seen_domain_hits: Set[str] = set()
    domain_regex = re.compile(r"\b([a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+\.[a-zA-Z]{2,})\b")

    def inspect_text_blob(member_name: str, text: str) -> None:
        low_name = member_name.lower()
        inspected_files.append(member_name)
        if low_name.endswith("shutdown.log") or "shutdown" in Path(low_name).name:
            findings.extend(audit_shutdown_log_text(text, source_name=member_name))

        # Scan network/analytics logs for known Pegasus / Cytrox / Intellexa / Echap C2 domains
        if ioc_domains and any(k in low_name for k in ("shutdown", "netstat", "mdns", "network", "webkit", "wifi", "dns", "log")):
            for cand in domain_regex.findall(text):
                matched = match_domain(cand, ioc_domains)
                if matched and matched not in seen_domain_hits:
                    seen_domain_hits.add(matched)
                    findings.append(
                        IosFinding(
                            severity="CRITICAL",
                            category="Zero-Click / sysdiagnose IOC Domain",
                            title=f"Matched known spyware/stalkerware domain in sysdiagnose: {matched}",
                            artifact=member_name,
                            detail="Domain matched against Echap, AmnestyTech (Pegasus/Cytrox), or Intellexa Predator threat feeds.",
                        )
                    )

    if target_path.is_file() and (target_path.name.endswith(".tar.gz") or target_path.name.endswith(".tgz")):
        with tarfile.open(target_path, "r:gz") as tf:
            for member in tf.getmembers():
                if not member.isfile() or member.size > 15 * 1024 * 1024:
                    continue
                low_m = member.name.lower()
                if low_m.endswith((".log", ".txt", ".ips", ".plist")) or "shutdown" in low_m:
                    fh = tf.extractfile(member)
                    if fh is not None:
                        data = fh.read().decode("utf-8", errors="replace")
                        inspect_text_blob(member.name, data)
    elif target_path.is_dir():
        for p in sorted(target_path.rglob("*")):
            if not p.is_file() or p.stat().st_size > 15 * 1024 * 1024:
                continue
            low_p = p.name.lower()
            if low_p.endswith((".log", ".txt", ".ips")) or "shutdown" in low_p:
                rel = str(p.relative_to(target_path))
                inspect_text_blob(rel, p.read_text(encoding="utf-8", errors="replace"))
    elif target_path.is_file():
        # Single Shutdown.log or log file
        inspect_text_blob(target_path.name, target_path.read_text(encoding="utf-8", errors="replace"))
    else:
        raise FileNotFoundError(f"sysdiagnose file or folder not found: {target_path}")

    device_meta = {
        "device_name": target_path.name,
        "product_type": "iOS sysdiagnose",
        "ios_version": "sysdiagnose",
        "build_version": "n/a",
        "udid": target_path.name,
        "last_backup": "n/a",
        "is_encrypted": False,
        "installed_apps": [],
        "scan_time_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
    }
    return (
        device_meta,
        findings,
        inspected_files[:200],
        {"bundles": len(ioc_bundles), "domains": len(ioc_domains)},
    )


def scan_ios_backup(
    backup_dir: Path,
    refresh_iocs: bool = False,
    offline: bool = False,
) -> Tuple[Dict[str, Any], List[IosFinding], List[str], Dict[str, int]]:
    device_meta, is_encrypted = read_backup_metadata(backup_dir)
    if is_encrypted:
        raise RuntimeError(
            "This iOS backup is encrypted. Create a temporary unencrypted local backup in Finder/iTunes "
            "(or decrypt it first with MVT / iphone_backup_decrypt) so SpySpotter can inspect Manifest.db and plists."
        )

    ioc_bundles, ioc_domains = load_echap_iocs(refresh=refresh_iocs, offline=offline)
    manifest_rows = query_manifest_files(backup_dir)

    findings: List[IosFinding] = []
    bundles, app_findings = audit_installed_apps(device_meta, manifest_rows, ioc_bundles)
    findings += app_findings
    findings += audit_configuration_profiles_and_mdm(backup_dir, manifest_rows)
    findings += audit_safari_and_sms_domains(backup_dir, manifest_rows, ioc_domains)
    findings += audit_jailbreak_artifacts(manifest_rows)

    return device_meta, findings, bundles, {"bundles": len(ioc_bundles), "domains": len(ioc_domains)}


def main() -> int:
    parser = argparse.ArgumentParser(description=f"SpySpotter Desktop v{VERSION} — iPhone (iOS) Backup Forensic Scanner")
    parser.add_argument("backup_dir", help="Path to local iOS backup folder containing Manifest.db and Info.plist")
    parser.add_argument("--refresh-iocs", action="store_true", help="Force re-download of threat intelligence feeds")
    parser.add_argument("--offline", action="store_true", help="Use cached IOCs only without network access")
    parser.add_argument("--out-dir", default=".", help="Output directory for HTML/JSON reports")
    parser.add_argument("--json", action="store_true", help="Also write JSON forensic report")
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI colors")
    args = parser.parse_args()

    if args.no_color or not sys.stdout.isatty():
        Color.disable()

    backup_path = Path(args.backup_dir).expanduser().resolve()
    if not backup_path.exists():
        print(f"{Color.RED}[ERROR] Backup folder or sysdiagnose archive not found: {backup_path}{Color.RESET}")
        return 1

    is_sysdiag = backup_path.is_file() or not (backup_path / "Manifest.db").is_file()
    mode_label = "iOS sysdiagnose / Shutdown.log Forensic Scanner" if is_sysdiag else "iOS Backup Forensic Scanner"
    print(f"{Color.BOLD}{Color.CYAN}=== SpySpotter Desktop v{VERSION} — {mode_label} ==={Color.RESET}")
    try:
        if is_sysdiag:
            device_meta, findings, bundles, ioc_stats = scan_ios_sysdiagnose(
                backup_path, refresh_iocs=args.refresh_iocs, offline=args.offline
            )
        else:
            device_meta, findings, bundles, ioc_stats = scan_ios_backup(
                backup_path, refresh_iocs=args.refresh_iocs, offline=args.offline
            )
    except Exception as exc:
        print(f"{Color.RED}[ERROR] {exc}{Color.RESET}")
        return 1

    print(
        f"[*] Backup: {Color.BOLD}{device_meta['device_name']}{Color.RESET} "
        f"({device_meta['product_type']}, iOS {device_meta['ios_version']})"
    )
    print(f"[*] Inspected {len(bundles)} installed iOS app bundle(s) against {ioc_stats['bundles']} IOCs & {ioc_stats['domains']} domains.")

    sev_colors = {"CRITICAL": Color.RED, "HIGH": Color.RED, "MEDIUM": Color.YELLOW, "INFO": Color.CYAN}
    sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "INFO": 3}
    findings.sort(key=lambda f: (sev_order.get(f.severity, 9), f.category))

    print(f"\n{Color.BOLD}--- iOS Scan Summary ---{Color.RESET}")
    if not findings:
        print(f"{Color.GREEN}[CLEAN] No stalkerware indicators, MDM profiles, or jailbreak artifacts found.{Color.RESET}")
    else:
        for f in findings:
            col = sev_colors.get(f.severity, "")
            print(f"{col}[{f.severity}]{Color.RESET} {f.category}: {Color.BOLD}{f.title}{Color.RESET}")
            print(f"       Artifact: {f.artifact} — {f.detail}")

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    safe_name = re.sub(r"[^A-Za-z0-9_-]+", "_", device_meta["device_name"]).strip("_") or "iPhone"
    stamp = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
    html_path = out_dir / f"spyspotter_ios_report_{safe_name}_{stamp}.html"
    report_sha256 = generate_html_report(device_meta, findings, bundles, ioc_stats, html_path)
    print(f"\n{Color.GREEN}[+] HTML forensic report saved to: {html_path.resolve()}{Color.RESET}")
    print(f"{Color.CYAN}[+] Report SHA-256 Integrity Seal: {report_sha256}{Color.RESET}")

    if args.json:
        json_path = out_dir / f"spyspotter_ios_report_{safe_name}_{stamp}.json"
        payload = {
            "version": VERSION,
            "report_sha256": report_sha256,
            "device": device_meta,
            "ioc_counts": ioc_stats,
            "findings": [dataclasses.asdict(f) for f in findings],
            "installed_bundles": bundles,
        }
        json_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        print(f"{Color.GREEN}[+] JSON forensic report saved to: {json_path.resolve()}{Color.RESET}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
