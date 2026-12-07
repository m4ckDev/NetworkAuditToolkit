#!/usr/bin/env python3
"""Example: audit several of your own hosts and save a combined JSON report.

Edit HOSTS to machines you own or are authorized to test.
Run:  python examples/automated_audit.py
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.security_auditor import audit  # noqa: E402

HOSTS = ["127.0.0.1"]  # replace with your own hosts


def main() -> int:
    report = {}
    for host in HOSTS:
        print(f"Auditing {host}…")
        report[host] = audit(host)
        print(f"  {len(report[host])} finding(s)")
    out = Path(__file__).with_name("audit_results.json")
    out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"Combined report saved to {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
