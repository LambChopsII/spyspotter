#!/usr/bin/env python3
"""
SpySpotter Desktop GUI v1.2.0 — Unified Android (USB ADB) + iPhone (iOS Backup) Scanner

Place spyspotter_gui.py, spyspotter_adb.py, and spyspotter_ios.py in the same folder and run:
    python3 spyspotter_gui.py

Features:
  - Tab 1 (Android USB): Auto-detects plugged-in Android devices over ADB, hashes APKs,
    audits Accessibility/Device Admin/Notification Listeners/AppOps, and checks Echap IOCs.
  - Tab 2 (iPhone Backup): Scans local unencrypted iOS backups for MDM profiles, custom root
    certificates, stalkerware bundle IDs, Safari/SMS spyware domains, and jailbreak artifacts.
  - Unified color-coded Findings table, detail inspector, live log, and one-click HTML report.
"""

from __future__ import annotations

import dataclasses
import datetime as dt
import json
import os
import platform
import queue
import re
import subprocess
import sys
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Any, Dict, List, Optional
import webbrowser

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

try:
    import spyspotter_adb as android_scanner
except ImportError as exc:
    raise SystemExit(
        "Could not import spyspotter_adb.py. Place spyspotter_gui.py in the same folder as spyspotter_adb.py."
    ) from exc

try:
    import spyspotter_ios as ios_scanner
except ImportError:
    ios_scanner = None  # type: ignore[assignment]


BG = "#0D1117"
SURFACE = "#161B22"
SURFACE_ALT = "#21262D"
BORDER = "#30363D"
TEAL = "#2DD4BF"
RED = "#F87171"
ORANGE = "#FB923C"
AMBER = "#FBBF24"
BLUE = "#60A5FA"
TEXT = "#F0F6FC"
MUTED = "#9CA3AF"


@dataclasses.dataclass
class UnifiedFinding:
    severity: str
    category: str
    title: str
    target: str
    detail: str


class SpySpotterDesktopApp:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title("SpySpotter Desktop v1.2.0 — Android & iOS Forensic Scanner")
        self.root.geometry("1060x760")
        self.root.minsize(900, 640)
        self.root.configure(bg=BG)

        self.adb_bin: Optional[str] = None
        self.connected_serial: Optional[str] = None
        self.is_scanning: bool = False
        self.last_html_report: Optional[Path] = None
        self.findings_by_iid: Dict[str, UnifiedFinding] = {}

        self.ui_queue: "queue.Queue[tuple]" = queue.Queue()

        # Shared & per-platform options
        self.var_hash_all = tk.BooleanVar(value=False)
        self.var_refresh_iocs = tk.BooleanVar(value=False)
        self.var_save_json = tk.BooleanVar(value=False)
        self.var_out_dir = tk.StringVar(value=str(Path.home() / "SpySpotterReports"))
        self.var_ios_backup_dir = tk.StringVar(value=self._default_ios_backup_hint())

        self._configure_styles()
        self._build_layout()

        self._detect_adb_once()
        self.root.after(150, self._drain_ui_queue)
        self.root.after(400, self._poll_usb_device)

    def _default_ios_backup_hint(self) -> str:
        candidates = [
            Path.home() / "Library" / "Application Support" / "MobileSync" / "Backup",
            Path.home() / "Apple" / "MobileSync" / "Backup",
            Path.home() / "AppData" / "Roaming" / "Apple Computer" / "MobileSync" / "Backup",
        ]
        for c in candidates:
            if c.is_dir():
                return str(c)
        return ""

    def _configure_styles(self) -> None:
        style = ttk.Style()
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass

        style.configure("TFrame", background=BG)
        style.configure("Card.TFrame", background=SURFACE)
        style.configure("TLabel", background=BG, foreground=TEXT, font=("Sans", 10))
        style.configure("Card.TLabel", background=SURFACE, foreground=TEXT, font=("Sans", 10))

        style.configure(
            "Primary.TButton",
            background=TEAL,
            foreground="#042F2E",
            font=("Sans", 10, "bold"),
            padding=(16, 9),
            borderwidth=0,
        )
        style.map(
            "Primary.TButton",
            background=[("disabled", SURFACE_ALT), ("active", "#5EEAD4")],
            foreground=[("disabled", MUTED)],
        )

        style.configure(
            "Secondary.TButton",
            background=SURFACE_ALT,
            foreground=TEXT,
            font=("Sans", 9, "bold"),
            padding=(12, 7),
            borderwidth=0,
        )
        style.map("Secondary.TButton", background=[("active", "#30363D")])

        style.configure("TCheckbutton", background=SURFACE, foreground=TEXT, font=("Sans", 9))
        style.map("TCheckbutton", background=[("active", SURFACE)])

        style.configure("TNotebook", background=BG, borderwidth=0)
        style.configure(
            "TNotebook.Tab",
            background=SURFACE_ALT,
            foreground=MUTED,
            padding=(16, 8),
            font=("Sans", 9, "bold"),
        )
        style.map(
            "TNotebook.Tab",
            background=[("selected", SURFACE)],
            foreground=[("selected", TEAL)],
        )

        style.configure(
            "Treeview",
            background=SURFACE,
            foreground=TEXT,
            fieldbackground=SURFACE,
            rowheight=28,
            borderwidth=0,
            font=("Sans", 9),
        )
        style.configure(
            "Treeview.Heading",
            background=SURFACE_ALT,
            foreground=MUTED,
            font=("Sans", 9, "bold"),
            borderwidth=0,
        )
        style.map("Treeview", background=[("selected", "#1F2937")], foreground=[("selected", TEXT)])

        style.configure(
            "Horizontal.TProgressbar",
            troughcolor=SURFACE_ALT,
            background=TEAL,
            borderwidth=0,
            thickness=8,
        )

    def _build_layout(self) -> None:
        container = ttk.Frame(self.root, padding=18)
        container.pack(fill="both", expand=True)

        # Header
        header = ttk.Frame(container)
        header.pack(fill="x", pady=(0, 12))

        title_col = ttk.Frame(header)
        title_col.pack(side="left", fill="x", expand=True)
        tk.Label(
            title_col,
            text="SpySpotter Desktop v1.2.0",
            bg=BG,
            fg=TEAL,
            font=("Sans", 18, "bold"),
        ).pack(anchor="w")
        tk.Label(
            title_col,
            text="Unified Android (USB ADB) & iPhone (iOS Backup) Forensic Stalkerware Scanner",
            bg=BG,
            fg=MUTED,
            font=("Sans", 10),
        ).pack(anchor="w")

        ttk.Button(
            header,
            text="Report Folder...",
            style="Secondary.TButton",
            command=self._choose_out_dir,
        ).pack(side="right")

        # Mode Switcher Notebook (Android USB vs iPhone Backup)
        mode_nb = ttk.Notebook(container)
        mode_nb.pack(fill="x", pady=(0, 12))

        # --- Tab 1: Android USB ADB ---
        android_tab = tk.Frame(mode_nb, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1)
        mode_nb.add(android_tab, text="Android (USB ADB)")
        a_inner = ttk.Frame(android_tab, style="Card.TFrame", padding=14)
        a_inner.pack(fill="x")

        a_status_row = ttk.Frame(a_inner, style="Card.TFrame")
        a_status_row.pack(fill="x")

        self.lbl_device_status = tk.Label(
            a_status_row,
            text="Checking for connected Android device...",
            bg=SURFACE,
            fg=AMBER,
            font=("Sans", 11, "bold"),
            anchor="w",
        )
        self.lbl_device_status.pack(side="left", fill="x", expand=True)

        a_btns = ttk.Frame(a_inner, style="Card.TFrame")
        a_btns.pack(fill="x", pady=(10, 0))

        self.btn_android_scan = ttk.Button(
            a_btns,
            text="Start Android Scan",
            style="Primary.TButton",
            command=self._start_android_scan,
            state="disabled",
        )
        self.btn_android_scan.pack(side="left")

        self.btn_start_shizuku = ttk.Button(
            a_btns,
            text="Start Shizuku (USB)",
            style="Secondary.TButton",
            command=self._start_shizuku_usb,
            state="disabled",
        )
        self.btn_start_shizuku.pack(side="left", padx=(10, 0))

        ttk.Button(
            a_btns,
            text="USB Debugging Help",
            style="Secondary.TButton",
            command=self._show_usb_help,
        ).pack(side="right")

        a_opts = ttk.Frame(a_inner, style="Card.TFrame")
        a_opts.pack(fill="x", pady=(10, 0))
        ttk.Checkbutton(
            a_opts,
            text="Hash ALL 3rd-party APKs (slower, thorough)",
            variable=self.var_hash_all,
        ).pack(side="left", padx=(0, 16))
        ttk.Checkbutton(
            a_opts,
            text="Force refresh threat feeds (Echap + AmnestyTech + Intellexa)",
            variable=self.var_refresh_iocs,
        ).pack(side="left", padx=(0, 16))
        ttk.Checkbutton(
            a_opts,
            text="Also save JSON",
            variable=self.var_save_json,
        ).pack(side="left")

        # --- Tab 2: iPhone (iOS Backup) ---
        ios_tab = tk.Frame(mode_nb, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1)
        mode_nb.add(ios_tab, text="iPhone (iOS Backup)")
        i_inner = ttk.Frame(ios_tab, style="Card.TFrame", padding=14)
        i_inner.pack(fill="x")

        i_top = ttk.Frame(i_inner, style="Card.TFrame")
        i_top.pack(fill="x")

        tk.Label(
            i_top,
            text="iOS Backup Folder OR sysdiagnose (.tar.gz / Shutdown.log):",
            bg=SURFACE,
            fg=TEXT,
            font=("Sans", 10, "bold"),
        ).pack(side="left")

        ttk.Button(
            i_top,
            text="iPhone Backup Guide",
            style="Secondary.TButton",
            command=self._show_ios_help,
        ).pack(side="right", padx=(8, 0))

        self.btn_ios_scan = ttk.Button(
            i_top,
            text="Start iOS Scan",
            style="Primary.TButton",
            command=self._start_ios_scan,
            state="normal" if ios_scanner is not None else "disabled",
        )
        self.btn_ios_scan.pack(side="right")

        i_path_row = ttk.Frame(i_inner, style="Card.TFrame")
        i_path_row.pack(fill="x", pady=(10, 0))

        self.entry_ios_path = tk.Entry(
            i_path_row,
            textvariable=self.var_ios_backup_dir,
            bg=BG,
            fg=TEXT,
            insertbackground=TEXT,
            relief="flat",
            highlightbackground=BORDER,
            highlightthickness=1,
            font=("Monospace", 9),
        )
        self.entry_ios_path.pack(side="left", fill="x", expand=True, ipady=6, padx=(0, 8))

        ttk.Button(
            i_path_row,
            text="Select sysdiagnose...",
            style="Secondary.TButton",
            command=self._choose_ios_sysdiagnose,
        ).pack(side="right", padx=(6, 0))

        ttk.Button(
            i_path_row,
            text="Browse Folder...",
            style="Secondary.TButton",
            command=self._choose_ios_backup_dir,
        ).pack(side="right")

        i_opts = ttk.Frame(i_inner, style="Card.TFrame")
        i_opts.pack(fill="x", pady=(10, 0))
        ttk.Checkbutton(
            i_opts,
            text="Force refresh threat feeds (Echap + AmnestyTech + Intellexa)",
            variable=self.var_refresh_iocs,
        ).pack(side="left", padx=(0, 16))
        ttk.Checkbutton(
            i_opts,
            text="Also save JSON",
            variable=self.var_save_json,
        ).pack(side="left")

        if ios_scanner is None:
            tk.Label(
                i_opts,
                text="Place spyspotter_ios.py in this folder to enable iOS scanning.",
                bg=SURFACE,
                fg=RED,
                font=("Sans", 9),
            ).pack(side="right")

        # Shared Progress Bar
        prog_card = tk.Frame(container, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1)
        prog_card.pack(fill="x", pady=(0, 12))
        prog_inner = ttk.Frame(prog_card, style="Card.TFrame", padding=(14, 10))
        prog_inner.pack(fill="x")

        self.progress = ttk.Progressbar(
            prog_inner,
            style="Horizontal.TProgressbar",
            mode="determinate",
            maximum=100,
        )
        self.progress.pack(fill="x", pady=(0, 5))

        self.lbl_progress = tk.Label(
            prog_inner,
            text="Ready. Connect an Android phone via USB or select an iPhone backup folder.",
            bg=SURFACE,
            fg=MUTED,
            font=("Sans", 9),
            anchor="w",
        )
        self.lbl_progress.pack(fill="x")

        # KPI Cards
        kpi_row = ttk.Frame(container)
        kpi_row.pack(fill="x", pady=(0, 12))

        self.kpi_critical = self._make_kpi_card(kpi_row, "CRITICAL", "0", RED)
        self.kpi_high = self._make_kpi_card(kpi_row, "HIGH", "0", ORANGE)
        self.kpi_medium = self._make_kpi_card(kpi_row, "MEDIUM", "0", AMBER)
        self.kpi_apps = self._make_kpi_card(kpi_row, "APPS INSPECTED", "—", TEAL)

        # Results Notebook
        results_nb = ttk.Notebook(container)
        results_nb.pack(fill="both", expand=True)

        findings_tab = ttk.Frame(results_nb)
        results_nb.add(findings_tab, text="Security Findings")

        tree_frame = ttk.Frame(findings_tab)
        tree_frame.pack(fill="both", expand=True, pady=(8, 8))

        cols = ("severity", "category", "target", "title")
        self.tree = ttk.Treeview(tree_frame, columns=cols, show="headings", selectmode="browse")
        self.tree.heading("severity", text="Severity")
        self.tree.heading("category", text="Category")
        self.tree.heading("target", text="Package / Artifact")
        self.tree.heading("title", text="Finding")

        self.tree.column("severity", width=95, anchor="center", stretch=False)
        self.tree.column("category", width=190, anchor="w", stretch=False)
        self.tree.column("target", width=240, anchor="w", stretch=False)
        self.tree.column("title", width=420, anchor="w", stretch=True)

        self.tree.tag_configure("CRITICAL", foreground=RED)
        self.tree.tag_configure("HIGH", foreground=ORANGE)
        self.tree.tag_configure("MEDIUM", foreground=AMBER)
        self.tree.tag_configure("INFO", foreground=BLUE)

        vsb = ttk.Scrollbar(tree_frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=vsb.set)
        self.tree.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")
        self.tree.bind("<<TreeviewSelect>>", self._on_select_finding)

        detail_card = tk.Frame(findings_tab, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1)
        detail_card.pack(fill="x")
        self.lbl_detail = tk.Label(
            detail_card,
            text="Select any finding above to inspect full details. Safety tip: never uninstall confirmed stalkerware before creating a safety plan.",
            bg=SURFACE,
            fg=MUTED,
            font=("Sans", 9),
            justify="left",
            wraplength=980,
            anchor="w",
            padx=12,
            pady=10,
        )
        self.lbl_detail.pack(fill="x")

        log_tab = ttk.Frame(results_nb)
        results_nb.add(log_tab, text="Scan Log")
        self.txt_log = tk.Text(
            log_tab,
            bg=SURFACE,
            fg=TEXT,
            insertbackground=TEXT,
            relief="flat",
            font=("Monospace", 9),
            state="disabled",
            wrap="word",
            padx=10,
            pady=10,
        )
        self.txt_log.pack(fill="both", expand=True, pady=(8, 0))

        # Footer
        footer = ttk.Frame(container)
        footer.pack(fill="x", pady=(10, 0))

        self.lbl_report_path = tk.Label(
            footer,
            text=f"Reports folder: {self.var_out_dir.get()}",
            bg=BG,
            fg=MUTED,
            font=("Sans", 9),
        )
        self.lbl_report_path.pack(side="left")

        ttk.Button(
            footer,
            text="Open Reports Folder",
            style="Secondary.TButton",
            command=self._open_reports_folder,
        ).pack(side="right", padx=(8, 0))

        self.btn_open_report = ttk.Button(
            footer,
            text="Open HTML Report in Browser",
            style="Primary.TButton",
            command=self._open_last_report,
            state="disabled",
        )
        self.btn_open_report.pack(side="right")

    def _make_kpi_card(self, parent: ttk.Frame, label: str, initial: str, color: str) -> tk.Label:
        card = tk.Frame(parent, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1)
        card.pack(side="left", fill="x", expand=True, padx=4)
        tk.Label(card, text=label, bg=SURFACE, fg=MUTED, font=("Sans", 8, "bold")).pack(
            anchor="w", padx=12, pady=(8, 2)
        )
        val_lbl = tk.Label(card, text=initial, bg=SURFACE, fg=color, font=("Sans", 20, "bold"))
        val_lbl.pack(anchor="w", padx=12, pady=(0, 8))
        return val_lbl

    def _append_log(self, message: str) -> None:
        stamp = dt.datetime.now().strftime("%H:%M:%S")
        self.txt_log.configure(state="normal")
        self.txt_log.insert("end", f"[{stamp}] {message}\n")
        self.txt_log.see("end")
        self.txt_log.configure(state="disabled")

    def _detect_adb_once(self) -> None:
        try:
            self.adb_bin = android_scanner.find_adb_binary()
            self._append_log(f"Found ADB binary: {self.adb_bin}")
        except FileNotFoundError as exc:
            self.adb_bin = None
            self.lbl_device_status.configure(text="ADB not found — install Android Platform Tools", fg=RED)
            self._append_log(f"ADB notice: {exc}")

    def _poll_usb_device(self) -> None:
        if not self.is_scanning and self.adb_bin:
            threading.Thread(target=self._poll_usb_worker, daemon=True).start()
        self.root.after(2500, self._poll_usb_device)

    def _poll_usb_worker(self) -> None:
        if not self.adb_bin:
            return
        try:
            adb = android_scanner.AdbClient(self.adb_bin)
            devices = adb.list_devices()
            if not devices:
                self.ui_queue.put(("device", None, "No Android phone detected over USB", AMBER))
                return
            authorized = [d for d in devices if d[1] == "device"]
            if not authorized:
                self.ui_queue.put(
                    ("device", None, "Phone detected — tap 'Allow USB debugging' on your phone", AMBER)
                )
                return
            serial = authorized[0][0]
            adb.serial = serial
            mfg = adb.shell("getprop ro.product.manufacturer", timeout=5)
            model = adb.shell("getprop ro.product.model", timeout=5)
            ver = adb.shell("getprop ro.build.version.release", timeout=5)
            label = f"Connected: {mfg} {model} (Android {ver}) [{serial}]"
            self.ui_queue.put(("device", serial, label, TEAL))
        except Exception as exc:
            self.ui_queue.put(("device", None, f"USB check error: {exc}", RED))

    def _choose_out_dir(self) -> None:
        chosen = filedialog.askdirectory(initialdir=self.var_out_dir.get(), title="Select Report Folder")
        if chosen:
            self.var_out_dir.set(chosen)
            self.lbl_report_path.configure(text=f"Reports folder: {chosen}")

    def _choose_ios_backup_dir(self) -> None:
        initial = self.var_ios_backup_dir.get() or str(Path.home())
        chosen = filedialog.askdirectory(initialdir=initial, title="Select iPhone Backup Folder (contains Manifest.db)")
        if chosen:
            self.var_ios_backup_dir.set(chosen)

    def _choose_ios_sysdiagnose(self) -> None:
        chosen = filedialog.askopenfilename(
            initialdir=str(Path.home()),
            title="Select iOS sysdiagnose (.tar.gz) or Shutdown.log",
            filetypes=[("iOS sysdiagnose / logs", "*.tar.gz *.tgz *.log *.txt"), ("All files", "*.*")],
        )
        if chosen:
            self.var_ios_backup_dir.set(chosen)

    def _show_usb_help(self) -> None:
        messagebox.showinfo(
            "How to Enable USB Debugging (Android)",
            "1. Open Settings → About phone and tap 'Build number' 7 times.\n"
            "2. Go to Settings → System → Developer options and enable 'USB debugging'.\n"
            "3. Plug in your phone via USB and tap 'Allow' on the RSA prompt.\n\n"
            "Tip: Turn USB debugging back off once your forensic scan is complete.",
        )

    def _show_ios_help(self) -> None:
        messagebox.showinfo(
            "How to Create a Local iPhone Backup",
            "• macOS (Finder) or Windows (Apple Devices / iTunes): Plug in the iPhone, choose 'Back up all of the data on your iPhone to this computer', leave 'Encrypt local backup' UNCHECKED for this temporary scan, and click Back Up Now.\n\n"
            "• Linux: Install libimobiledevice and run:\n"
            "    idevicebackup2 backup --full ~/iphone_backup\n\n"
            "Then select the inner folder that directly contains Manifest.db and Info.plist.\n"
            "Delete the temporary unencrypted backup after reviewing your report.",
        )

    def _set_scan_buttons_busy(self, busy: bool) -> None:
        self.is_scanning = busy
        if busy:
            self.btn_android_scan.configure(state="disabled")
            self.btn_start_shizuku.configure(state="disabled")
            self.btn_ios_scan.configure(state="disabled")
            self.btn_open_report.configure(state="disabled")
        else:
            self.btn_android_scan.configure(state="normal" if self.connected_serial else "disabled")
            self.btn_start_shizuku.configure(state="normal" if self.connected_serial else "disabled")
            self.btn_ios_scan.configure(state="normal" if ios_scanner is not None else "disabled")

    def _prepare_new_scan(self, label: str) -> None:
        self._set_scan_buttons_busy(True)
        self.tree.delete(*self.tree.get_children())
        self.findings_by_iid.clear()
        self.progress["value"] = 5
        self._append_log(label)

    def _start_shizuku_usb(self) -> None:
        if self.is_scanning or not self.adb_bin or not self.connected_serial:
            return
        self._set_scan_buttons_busy(True)
        self.lbl_progress.configure(text="Starting Shizuku service over USB on connected phone...")
        self._append_log("Sending Shizuku USB startup command to connected device...")
        threading.Thread(
            target=self._shizuku_worker,
            args=(self.adb_bin, self.connected_serial),
            daemon=True,
        ).start()

    def _shizuku_worker(self, adb_bin: str, serial: str) -> None:
        try:
            adb = android_scanner.AdbClient(adb_bin, serial=serial)
            ok, msg = android_scanner.start_shizuku_over_adb(adb)
            self.ui_queue.put(("shizuku_done", ok, msg))
        except Exception as exc:
            self.ui_queue.put(("shizuku_done", False, str(exc)))

    def _start_android_scan(self) -> None:
        if self.is_scanning or not self.adb_bin or not self.connected_serial:
            return
        self._prepare_new_scan("Starting Android USB forensic scan...")
        opts = {
            "adb_bin": self.adb_bin,
            "serial": self.connected_serial,
            "hash_all": self.var_hash_all.get(),
            "refresh_iocs": self.var_refresh_iocs.get(),
            "save_json": self.var_save_json.get(),
            "out_dir": Path(self.var_out_dir.get()),
        }
        threading.Thread(target=self._android_scan_worker, args=(opts,), daemon=True).start()

    def _start_ios_scan(self) -> None:
        if self.is_scanning or ios_scanner is None:
            return
        raw_path = self.var_ios_backup_dir.get().strip()
        if not raw_path:
            messagebox.showwarning("Select Backup Folder", "Choose a local iPhone backup folder containing Manifest.db first.")
            return
        backup_dir = Path(raw_path).expanduser().resolve()
        if not backup_dir.exists():
            messagebox.showerror("Path Not Found", f"Backup folder or sysdiagnose file does not exist:\n{backup_dir}")
            return

        self._prepare_new_scan(f"Starting iPhone backup forensic scan: {backup_dir}")
        opts = {
            "backup_dir": backup_dir,
            "refresh_iocs": self.var_refresh_iocs.get(),
            "save_json": self.var_save_json.get(),
            "out_dir": Path(self.var_out_dir.get()),
        }
        threading.Thread(target=self._ios_scan_worker, args=(opts,), daemon=True).start()

    def _android_scan_worker(self, opts: Dict[str, Any]) -> None:
        try:
            adb = android_scanner.AdbClient(opts["adb_bin"], serial=opts["serial"])

            self.ui_queue.put(("progress", 12, "Collecting Android device & security patch metadata..."))
            device_info = android_scanner.collect_device_info(adb)
            self.ui_queue.put(
                ("log", f"Target: {device_info['manufacturer']} {device_info['model']} (Android {device_info['android_version']})")
            )

            self.ui_queue.put(("progress", 28, "Loading synced threat feeds (Echap + AmnestyTech + Intellexa)..."))
            ioc_pkgs, ioc_hashes, ioc_domains, ioc_stats = android_scanner.load_all_iocs(refresh=opts["refresh_iocs"])
            self.ui_queue.put(
                ("log", f"Loaded {ioc_stats['packages']} package IOCs, {ioc_stats['hashes']} APK hashes, and {ioc_stats['domains']} domains.")
            )

            self.ui_queue.put(("progress", 48, "Inspecting third-party apps, sideload sources & hidden icons..."))
            packages = android_scanner.collect_third_party_packages(adb)

            self.ui_queue.put(("progress", 65, "Computing on-device APK SHA-256 hashes..."))
            android_scanner.hash_apks_on_device(adb, packages, hash_all=opts["hash_all"])

            raw_findings: List[android_scanner.Finding] = []
            raw_findings += android_scanner.audit_packages(packages, ioc_pkgs, ioc_hashes)

            self.ui_queue.put(("progress", 80, "Auditing Accessibility, Device Admins, Notifications & AppOps..."))
            third_party_set = {p.package_name for p in packages}
            raw_findings += android_scanner.audit_privileges_and_appops(adb, third_party_set)

            self.ui_queue.put(("progress", 90, "Checking proxies, Private DNS, /data/local/tmp, SELinux, Verified Boot & wake-locks..."))
            sideloaded_set = {p.package_name for p in packages if p.is_sideloaded}
            raw_findings += android_scanner.audit_network_and_system(
                adb,
                device_info,
                third_party_pkgs=third_party_set,
                ioc_domains=ioc_domains,
                sideloaded_pkgs=sideloaded_set,
            )
            self.ui_queue.put(("progress", 93, "Running zero-click & exploit-trace heuristics (processes, tombstones, patch age)..."))
            raw_findings += android_scanner.audit_zero_click_traces(adb, device_info)

            self.ui_queue.put(("progress", 96, "Writing tamper-evident SHA-256 HTML forensic report..."))
            out_dir: Path = opts["out_dir"]
            out_dir.mkdir(parents=True, exist_ok=True)
            safe_model = re.sub(r"[^A-Za-z0-9_-]+", "_", device_info["model"]).strip("_") or "Android"
            stamp = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
            html_path = out_dir / f"spyspotter_report_{safe_model}_{stamp}.html"

            report_sha256 = android_scanner.generate_html_report(
                device_info=device_info,
                findings=raw_findings,
                packages=packages,
                ioc_stats=ioc_stats,
                output_path=html_path,
            )
            self.ui_queue.put(("log", f"Report SHA-256 Integrity Seal: {report_sha256}"))

            if opts["save_json"]:
                json_path = out_dir / f"spyspotter_report_{safe_model}_{stamp}.json"
                payload = {
                    "version": android_scanner.VERSION,
                    "report_sha256": report_sha256,
                    "device": device_info,
                    "ioc_counts": ioc_stats,
                    "findings": [dataclasses.asdict(f) for f in raw_findings],
                    "packages": [dataclasses.asdict(p) for p in packages],
                }
                json_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
                self.ui_queue.put(("log", f"Saved JSON report: {json_path}"))

            unified = [
                UnifiedFinding(f.severity, f.category, f.title, f.package, f.detail)
                for f in raw_findings
            ]
            self.ui_queue.put(("log", f"Saved HTML report: {html_path}"))
            self.ui_queue.put(("done", unified, len(packages), html_path))
        except Exception as exc:
            self.ui_queue.put(("error", str(exc)))

    def _ios_scan_worker(self, opts: Dict[str, Any]) -> None:
        try:
            assert ios_scanner is not None
            backup_dir: Path = opts["backup_dir"]

            is_sysdiag = backup_dir.is_file() or not (backup_dir / "Manifest.db").is_file()
            if is_sysdiag:
                self.ui_queue.put(("progress", 20, "Scanning iOS sysdiagnose / Shutdown.log for zero-click anomalies & IOCs..."))
                device_meta, raw_findings, bundles, ioc_stats = ios_scanner.scan_ios_sysdiagnose(
                    backup_dir, refresh_iocs=opts["refresh_iocs"]
                )
            else:
                self.ui_queue.put(("progress", 20, "Reading iOS backup metadata & checking encryption..."))
                device_meta, raw_findings, bundles, ioc_stats = ios_scanner.scan_ios_backup(
                    backup_dir, refresh_iocs=opts["refresh_iocs"]
                )
            self.ui_queue.put(
                ("log", f"iOS Backup: {device_meta['device_name']} ({device_meta['product_type']}, iOS {device_meta['ios_version']})")
            )
            self.ui_queue.put(
                ("progress", 85, f"Inspected {len(bundles)} iOS app(s), MDM profiles, Safari/SMS & jailbreak indicators...")
            )

            out_dir: Path = opts["out_dir"]
            out_dir.mkdir(parents=True, exist_ok=True)
            safe_name = re.sub(r"[^A-Za-z0-9_-]+", "_", device_meta["device_name"]).strip("_") or "iPhone"
            stamp = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
            html_path = out_dir / f"spyspotter_ios_report_{safe_name}_{stamp}.html"

            report_sha256 = ios_scanner.generate_html_report(device_meta, raw_findings, bundles, ioc_stats, html_path)
            self.ui_queue.put(("log", f"Report SHA-256 Integrity Seal: {report_sha256}"))

            if opts["save_json"]:
                json_path = out_dir / f"spyspotter_ios_report_{safe_name}_{stamp}.json"
                payload = {
                    "version": ios_scanner.VERSION,
                    "report_sha256": report_sha256,
                    "device": device_meta,
                    "ioc_counts": ioc_stats,
                    "findings": [dataclasses.asdict(f) for f in raw_findings],
                    "installed_bundles": bundles,
                }
                json_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
                self.ui_queue.put(("log", f"Saved JSON report: {json_path}"))

            unified = [
                UnifiedFinding(f.severity, f.category, f.title, f.artifact, f.detail)
                for f in raw_findings
            ]
            self.ui_queue.put(("log", f"Saved HTML report: {html_path}"))
            self.ui_queue.put(("done", unified, len(bundles), html_path))
        except Exception as exc:
            self.ui_queue.put(("error", str(exc)))

    def _drain_ui_queue(self) -> None:
        while True:
            try:
                msg = self.ui_queue.get_nowait()
            except queue.Empty:
                break

            kind = msg[0]
            if kind == "device":
                _, serial, text, color = msg
                self.connected_serial = serial
                self.lbl_device_status.configure(text=text, fg=color)
                if not self.is_scanning:
                    self.btn_android_scan.configure(state="normal" if serial else "disabled")
                    self.btn_start_shizuku.configure(state="normal" if serial else "disabled")
            elif kind == "progress":
                _, pct, text = msg
                self.progress["value"] = pct
                self.lbl_progress.configure(text=text)
                self._append_log(text)
            elif kind == "log":
                self._append_log(msg[1])
            elif kind == "done":
                _, findings, app_count, html_path = msg
                self._render_results(findings, app_count, html_path)
            elif kind == "shizuku_done":
                _, ok, shizuku_msg = msg
                self._set_scan_buttons_busy(False)
                self._append_log(f"Shizuku USB: {shizuku_msg}")
                if ok:
                    self.lbl_progress.configure(text="Shizuku started on connected phone.")
                    messagebox.showinfo("Shizuku Started", shizuku_msg)
                else:
                    self.lbl_progress.configure(text="Could not start Shizuku over USB.")
                    messagebox.showwarning("Shizuku Setup Needed", shizuku_msg)
            elif kind == "error":
                self._set_scan_buttons_busy(False)
                self.progress["value"] = 0
                self.lbl_progress.configure(text=f"Scan failed: {msg[1]}")
                self._append_log(f"ERROR: {msg[1]}")
                messagebox.showerror("Scan Error", msg[1])

        self.root.after(150, self._drain_ui_queue)

    def _render_results(self, findings: List[UnifiedFinding], app_count: int, html_path: Path) -> None:
        self._set_scan_buttons_busy(False)
        self.last_html_report = html_path
        self.progress["value"] = 100
        self.lbl_progress.configure(text=f"Scan complete — {len(findings)} finding(s) logged. Report saved.")
        self.btn_open_report.configure(state="normal")

        sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "INFO": 3}
        sorted_findings = sorted(findings, key=lambda f: (sev_order.get(f.severity, 9), f.category))

        counts = {s: sum(1 for f in findings if f.severity == s) for s in ("CRITICAL", "HIGH", "MEDIUM")}
        self.kpi_critical.configure(text=str(counts["CRITICAL"]))
        self.kpi_high.configure(text=str(counts["HIGH"]))
        self.kpi_medium.configure(text=str(counts["MEDIUM"]))
        self.kpi_apps.configure(text=str(app_count))

        self.tree.delete(*self.tree.get_children())
        self.findings_by_iid.clear()
        if not sorted_findings:
            self.lbl_detail.configure(
                text="Clean scan: no known stalkerware indicators, suspicious profiles, or high-risk anomalies detected.",
                fg=TEAL,
            )
            return

        for idx, finding in enumerate(sorted_findings):
            iid = f"f_{idx}"
            self.findings_by_iid[iid] = finding
            self.tree.insert(
                "",
                "end",
                iid=iid,
                values=(finding.severity, finding.category, finding.target, finding.title),
                tags=(finding.severity,),
            )

        self.lbl_detail.configure(
            text="Click any row above to inspect full details, or click 'Open HTML Report in Browser' for the full printable report.",
            fg=MUTED,
        )

    def _on_select_finding(self, _event: Any) -> None:
        sel = self.tree.selection()
        if not sel:
            return
        finding = self.findings_by_iid.get(sel[0])
        if not finding:
            return
        self.lbl_detail.configure(
            text=f"[{finding.severity}] {finding.category} ({finding.target})\n{finding.title}\n{finding.detail}",
            fg=TEXT,
        )

    def _open_last_report(self) -> None:
        if self.last_html_report and self.last_html_report.exists():
            webbrowser.open(self.last_html_report.as_uri())

    def _open_reports_folder(self) -> None:
        folder = Path(self.var_out_dir.get())
        folder.mkdir(parents=True, exist_ok=True)
        system = platform.system()
        try:
            if system == "Windows":
                os.startfile(str(folder))  # type: ignore[attr-defined]
            elif system == "Darwin":
                subprocess.Popen(["open", str(folder)])
            else:
                subprocess.Popen(["xdg-open", str(folder)])
        except OSError as exc:
            messagebox.showerror("Cannot Open Folder", str(exc))


def main() -> int:
    root = tk.Tk()
    SpySpotterDesktopApp(root)
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())