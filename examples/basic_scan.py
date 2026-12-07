#!/usr/bin/env python3
"""Example: scan one host you own and print a summary.

Run:  python examples/basic_scan.py [host]
Default host is 127.0.0.1 — scanning your own machine.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.network_scanner import scan  # noqa: E402


def main() -> int:
    host = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    print(f"Scanning {host} (common ports)…")
    results = scan(host=host, ports=[22, 80, 443, 3389, 8080])
    if not results:
        print("No open ports found in the scanned set.")
        return 0
    for row in results:
        print(f"  {row['port']:>5}/{row['protocol']}  {row['service']:<12} {row['banner']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
