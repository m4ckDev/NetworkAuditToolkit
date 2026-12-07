#!/usr/bin/env python3
"""Rogue AP detector — compare a WiFi survey against your AP inventory.

Takes an airodump-ng CSV survey (or any CSV with BSSID/ESSID/Privacy columns)
and a plain-text inventory of your legitimate access points, then flags:

  * Your SSID being broadcast from a BSSID that is not in your inventory
    (rogue AP / evil twin candidate)
  * Your SSID appearing with weaker privacy than your inventory records
    (e.g., your WPA2 SSID also seen as Open)

Inventory format, one AP per line:  BSSID,ESSID,Privacy
    AA:BB:CC:DD:EE:FF,MyNetwork,WPA2
Lines starting with # are comments.

Examples:
    python -m src.rogue_ap_detector --survey survey-01.csv --inventory my-aps.txt
"""

from __future__ import annotations

import argparse
import csv
import io
import sys
from typing import Dict, List

try:
    from .utils.logging_config import get_logger
    from .utils.output_formatter import save_results
except ImportError:
    from utils.logging_config import get_logger  # type: ignore
    from utils.output_formatter import save_results  # type: ignore

log = get_logger("rogue_ap_detector")


def parse_inventory(text: str) -> Dict[str, Dict]:
    """Parse inventory text into {essid: {bssid: privacy}}."""
    inventory: Dict[str, Dict] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = [p.strip() for p in line.split(",")]
        if len(parts) < 2:
            continue
        bssid, essid = parts[0].upper(), parts[1]
        privacy = parts[2] if len(parts) > 2 else ""
        inventory.setdefault(essid, {})[bssid] = privacy
    return inventory


def parse_airodump_csv(text: str) -> List[Dict]:
    """Parse the AP section of an airodump-ng CSV export."""
    aps: List[Dict] = []
    lines = text.splitlines()
    header_idx = next((i for i, l in enumerate(lines) if l.strip().startswith("BSSID")), None)
    if header_idx is None:
        return aps
    section: List[str] = []
    for line in lines[header_idx:]:
        if not line.strip():
            break  # blank line ends the AP section; station section follows
        section.append(line)
    reader = csv.DictReader(io.StringIO("\n".join(section)))
    for row in reader:
        clean = {(k or "").strip(): (v or "").strip() for k, v in row.items()}
        if clean.get("BSSID"):
            aps.append({
                "bssid": clean["BSSID"].upper(),
                "essid": clean.get("ESSID", ""),
                "privacy": clean.get("Privacy", ""),
                "channel": clean.get("channel", ""),
                "power": clean.get("Power", ""),
            })
    return aps


def detect(survey: List[Dict], inventory: Dict[str, Dict]) -> List[Dict]:
    """Compare surveyed APs against the inventory and return findings."""
    findings: List[Dict] = []
    for ap in survey:
        essid = ap["essid"]
        if essid not in inventory:
            continue  # a neighbor's network is not a finding
        known = inventory[essid]
        if ap["bssid"] not in known:
            findings.append({
                "check": "unknown_bssid",
                "severity": "high",
                "detail": f"SSID '{essid}' broadcast by unknown BSSID {ap['bssid']} (ch {ap['channel']}, {ap['privacy']}) — rogue AP / evil twin candidate",
            })
        else:
            expected = known[ap["bssid"]]
            if expected and expected.upper() not in ap["privacy"].upper():
                findings.append({
                    "check": "privacy_mismatch",
                    "severity": "review",
                    "detail": f"{ap['bssid']} ('{essid}') surveyed as '{ap['privacy']}' but inventory says '{expected}'",
                })
    return findings


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="NetworkAuditToolkit — rogue AP detector")
    parser.add_argument("--survey", required=True, help="Airodump-ng CSV survey file")
    parser.add_argument("--inventory", required=True, help="Your AP inventory file (BSSID,ESSID,Privacy per line)")
    parser.add_argument("--output", help="Save findings to this file")
    parser.add_argument("--format", choices=["text", "json", "csv"], default="text")
    args = parser.parse_args(argv)

    try:
        survey = parse_airodump_csv(open(args.survey, encoding="utf-8", errors="ignore").read())
        inventory = parse_inventory(open(args.inventory, encoding="utf-8", errors="ignore").read())
    except OSError as exc:
        log.error("Cannot read input: %s", exc)
        return 2

    log.info("Survey: %d AP(s); inventory covers %d SSID(s)", len(survey), len(inventory))
    findings = detect(survey, inventory)
    if args.output:
        save_results(findings, args.output, args.format)
        log.info("Saved %d finding(s) to %s", len(findings), args.output)
    else:
        for f in findings:
            print(f"[{f['severity'].upper()}] {f['check']}: {f['detail']}")
        if not findings:
            print("No rogue AP indicators: every surveyed AP for your SSIDs is in the inventory.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
