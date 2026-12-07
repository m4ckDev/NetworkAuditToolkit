#!/usr/bin/env python3
"""Persistence audit — read-only inventory of autostart entries.

Lists the places software registers to run automatically at boot or logon on
the machine you run it on, so you can review each entry against a baseline.
It does not remove, disable, or modify anything, and it never prints file
contents or secrets — names, locations, and the registered command only.

Supported sources:
  * Linux: user crontab (@reboot and scheduled lines), ~/.config/autostart,
    systemd user units, /etc/rc.local
  * macOS: LaunchAgents folders, user crontab
  * Windows: registry Run/RunOnce keys (HKCU + HKLM), Startup folders

Examples:
    python -m src.persistence_audit
    python -m src.persistence_audit --output autostart.json --format json
"""

from __future__ import annotations

import argparse
import glob
import os
import platform
import subprocess
import sys
from typing import Dict, List

try:
    from .utils.logging_config import get_logger
    from .utils.output_formatter import save_results
except ImportError:
    from utils.logging_config import get_logger  # type: ignore
    from utils.output_formatter import save_results  # type: ignore

log = get_logger("persistence_audit")


def entry(source: str, name: str, detail: str, location: str) -> Dict:
    return {"source": source, "name": name, "detail": detail, "location": location}


def parse_crontab(text: str, location: str) -> List[Dict]:
    """Parse crontab text into entries (comments and env lines skipped)."""
    entries: List[Dict] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or ("=" in line and " " not in line.split("=", 1)[0]):
            continue
        if line.startswith("@"):
            parts = line.split(None, 1)
            schedule, command = parts[0], parts[1] if len(parts) > 1 else ""
        else:
            parts = line.split(None, 5)
            if len(parts) < 6:
                continue
            schedule, command = " ".join(parts[:5]), parts[5]
        entries.append(entry("crontab", schedule, command, location))
    return entries


def linux_entries() -> List[Dict]:
    entries: List[Dict] = []
    try:
        out = subprocess.run(["crontab", "-l"], capture_output=True, text=True, timeout=5)
        if out.returncode == 0:
            entries.extend(parse_crontab(out.stdout, "user crontab"))
    except (OSError, subprocess.SubprocessError) as exc:
        log.debug("crontab read failed: %s", exc)

    for desktop in sorted(glob.glob(os.path.expanduser("~/.config/autostart/*.desktop"))):
        name, exec_line = os.path.basename(desktop), ""
        try:
            with open(desktop, encoding="utf-8", errors="ignore") as fh:
                for line in fh:
                    if line.startswith("Exec="):
                        exec_line = line.split("=", 1)[1].strip()
        except OSError:
            pass
        entries.append(entry("autostart", name, exec_line, desktop))

    unit_dir = os.path.expanduser("~/.config/systemd/user")
    if os.path.isdir(unit_dir):
        for unit in sorted(os.listdir(unit_dir)):
            if unit.endswith((".service", ".timer", ".path")):
                entries.append(entry("systemd-user", unit, "", os.path.join(unit_dir, unit)))

    if os.path.isfile("/etc/rc.local"):
        entries.append(entry("rc.local", "rc.local", "system boot script", "/etc/rc.local"))
    return entries


def macos_entries() -> List[Dict]:
    entries: List[Dict] = []
    for folder in ("~/Library/LaunchAgents", "/Library/LaunchAgents", "/Library/LaunchDaemons"):
        expanded = os.path.expanduser(folder)
        if os.path.isdir(expanded):
            for item in sorted(os.listdir(expanded)):
                if item.endswith(".plist"):
                    entries.append(entry("launchd", item, "", os.path.join(expanded, item)))
    try:
        out = subprocess.run(["crontab", "-l"], capture_output=True, text=True, timeout=5)
        if out.returncode == 0:
            entries.extend(parse_crontab(out.stdout, "user crontab"))
    except (OSError, subprocess.SubprocessError):
        pass
    return entries


def windows_entries() -> List[Dict]:
    entries: List[Dict] = []
    try:
        import winreg
    except ImportError:
        log.error("winreg unavailable — Windows checks require Windows.")
        return entries
    run_keys = [
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    ]
    hive_names = {winreg.HKEY_CURRENT_USER: "HKCU", winreg.HKEY_LOCAL_MACHINE: "HKLM"}
    for hive, path in run_keys:
        try:
            with winreg.OpenKey(hive, path) as key:
                index = 0
                while True:
                    try:
                        name, value, _ = winreg.EnumValue(key, index)
                        entries.append(entry("registry", name, str(value), f"{hive_names[hive]}\\{path}"))
                        index += 1
                    except OSError:
                        break
        except OSError:
            continue
    startup = os.path.join(os.environ.get("APPDATA", ""), r"Microsoft\Windows\Start Menu\Programs\Startup")
    if os.path.isdir(startup):
        for item in sorted(os.listdir(startup)):
            entries.append(entry("startup-folder", item, "", os.path.join(startup, item)))
    return entries


def audit_autostart() -> List[Dict]:
    """Collect autostart entries for the current platform (read-only)."""
    system = platform.system()
    if system == "Windows":
        return windows_entries()
    if system == "Darwin":
        return macos_entries()
    return linux_entries()


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="NetworkAuditToolkit — persistence (autostart) inventory, read-only")
    parser.add_argument("--output", help="Save the inventory to this file")
    parser.add_argument("--format", choices=["text", "json", "csv"], default="text")
    args = parser.parse_args(argv)

    entries = audit_autostart()
    if args.output:
        save_results(entries, args.output, args.format)
        log.info("Saved %d entr(ies) to %s", len(entries), args.output)
    else:
        for e in entries:
            print(f"[{e['source']}] {e['name']} — {e['detail']} ({e['location']})")
        print(f"{len(entries)} autostart entr(ies) found. Review each against your baseline.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
