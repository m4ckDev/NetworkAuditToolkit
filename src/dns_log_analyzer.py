#!/usr/bin/env python3
"""DNS log analyzer — offline detection of exfiltration and beacon patterns.

Reads a DNS query log you collected on your own network (Pi-hole log format,
or plain "timestamp client domain qtype" lines) and flags:

  * Long subdomain labels (possible data smuggled in queries)
  * High-entropy labels (encoded/encrypted-looking data)
  * TXT/NULL-heavy query patterns to a single domain
  * One client hammering one domain at metronome-regular intervals (beaconing)

It analyzes a log file you supply. It does not capture live traffic.

Examples:
    python -m src.dns_log_analyzer --log /var/log/pihole/pihole.log
    python -m src.dns_log_analyzer --log dns.log --output findings.json --format json
"""

from __future__ import annotations

import argparse
import math
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime
from typing import Dict, List, Optional

try:
    from .utils.logging_config import get_logger
    from .utils.output_formatter import save_results
except ImportError:
    from utils.logging_config import get_logger  # type: ignore
    from utils.output_formatter import save_results  # type: ignore

log = get_logger("dns_log_analyzer")

LONG_LABEL = 50          # characters in a single label
ENTROPY_LABEL_MIN = 20   # only judge entropy on labels at least this long
ENTROPY_THRESHOLD = 4.0  # bits per character
VOLUME_THRESHOLD = 500   # queries from one client to one registrable domain
BEACON_MIN_QUERIES = 10
BEACON_MAX_CV = 0.15     # coefficient of variation of intervals

_PIHOLE = re.compile(r"query\[(\w+)\]\s+(\S+)\s+from\s+(\d+\.\d+\.\d+\.\d+)")
_GENERIC = re.compile(
    r"(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})?\s*(?P<client>\d+\.\d+\.\d+\.\d+)?\s+(?P<domain>[a-zA-Z0-9._-]+\.[a-zA-Z]{2,})\s*(?P<qtype>A|AAAA|TXT|NULL|MX|CNAME)?"
)


def shannon_entropy(text: str) -> float:
    """Shannon entropy in bits per character."""
    if not text:
        return 0.0
    counts = Counter(text)
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def registrable_domain(domain: str) -> str:
    """Last two labels — a simplification that is fine for triage."""
    parts = domain.rstrip(".").split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else domain


def parse_log_line(line: str) -> Optional[Dict]:
    """Parse one log line into {client, domain, qtype, timestamp} or None."""
    m = _PIHOLE.search(line)
    if m:
        return {"qtype": m.group(1), "domain": m.group(2), "client": m.group(3), "timestamp": None}
    m = _GENERIC.search(line)
    if m and m.group("domain"):
        ts = None
        if m.group("ts"):
            try:
                ts = datetime.fromisoformat(m.group("ts").replace(" ", "T"))
            except ValueError:
                ts = None
        return {
            "qtype": m.group("qtype") or "",
            "domain": m.group("domain"),
            "client": m.group("client") or "unknown",
            "timestamp": ts,
        }
    return None


def analyze(records: List[Dict]) -> List[Dict]:
    """Return findings for a list of parsed DNS query records."""
    findings: List[Dict] = []

    def add(check: str, severity: str, detail: str) -> None:
        findings.append({"check": check, "severity": severity, "detail": detail})

    by_pair: Dict[tuple, List[Dict]] = defaultdict(list)
    txt_by_domain: Counter = Counter()
    total_by_domain: Counter = Counter()

    for rec in records:
        domain = rec["domain"].lower()
        reg = registrable_domain(domain)
        by_pair[(rec["client"], reg)].append(rec)
        total_by_domain[reg] += 1
        if rec["qtype"] in ("TXT", "NULL"):
            txt_by_domain[reg] += 1

        labels = domain.split(".")
        longest = max(labels, key=len) if labels else ""
        if len(longest) >= LONG_LABEL:
            add("long_label", "review", f"{rec['client']} queried a {len(longest)}-char label under {reg}: possible data in subdomain")
        elif len(longest) >= ENTROPY_LABEL_MIN and shannon_entropy(longest) >= ENTROPY_THRESHOLD:
            add("high_entropy_label", "review", f"{rec['client']} queried a high-entropy label under {reg}: possible encoded data")

    for reg, total in total_by_domain.items():
        txt = txt_by_domain.get(reg, 0)
        if total >= 20 and txt / total > 0.3:
            add("txt_heavy", "review", f"{txt}/{total} queries to {reg} are TXT/NULL — a common DNS tunneling shape")

    for (client, reg), recs in by_pair.items():
        if len(recs) >= VOLUME_THRESHOLD:
            add("high_volume", "review", f"{client} made {len(recs)} queries to {reg}")
        stamps = sorted(r["timestamp"] for r in recs if r["timestamp"])
        if len(stamps) >= BEACON_MIN_QUERIES:
            intervals = [(b - a).total_seconds() for a, b in zip(stamps, stamps[1:])]
            intervals = [i for i in intervals if i > 0]
            if len(intervals) >= BEACON_MIN_QUERIES - 1:
                mean = sum(intervals) / len(intervals)
                if mean > 0:
                    variance = sum((i - mean) ** 2 for i in intervals) / len(intervals)
                    cv = math.sqrt(variance) / mean
                    if cv <= BEACON_MAX_CV:
                        add("possible_beacon", "review", f"{client} queries {reg} every ~{mean:.0f}s with very regular timing (CV {cv:.2f})")
    # Deduplicate identical findings (long labels can repeat per query).
    seen, unique = set(), []
    for f in findings:
        key = (f["check"], f["detail"])
        if key not in seen:
            seen.add(key)
            unique.append(f)
    return unique


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="NetworkAuditToolkit — DNS log analyzer (offline, defensive)")
    parser.add_argument("--log", required=True, help="Path to a DNS query log (Pi-hole or generic format)")
    parser.add_argument("--output", help="Save findings to this file")
    parser.add_argument("--format", choices=["text", "json", "csv"], default="text")
    args = parser.parse_args(argv)

    records: List[Dict] = []
    try:
        with open(args.log, encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                rec = parse_log_line(line)
                if rec:
                    records.append(rec)
    except OSError as exc:
        log.error("Cannot read log: %s", exc)
        return 2

    log.info("Parsed %d DNS quer(ies) from %s", len(records), args.log)
    findings = analyze(records)
    if args.output:
        save_results(findings, args.output, args.format)
        log.info("Saved %d finding(s) to %s", len(findings), args.output)
    else:
        for f in findings:
            print(f"[{f['severity'].upper()}] {f['check']}: {f['detail']}")
        if not findings:
            print("No exfiltration/beacon patterns found in this log.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
