#!/usr/bin/env python3
"""Network discovery and path analysis.

Helps an auditor understand the network they are standing on during an
authorized assessment:

  * Host discovery — find live hosts on the local subnet (TCP-connect sweep)
  * Gateway detection — identify the default gateway and its open services
  * Path analysis — traceroute to a target to map the route traffic takes

This tool performs discovery and mapping only. It does not authenticate to,
proxy through, or relay traffic via any host.

Examples:
    python -m src.network_pivot_tool --network 192.168.1.0/24
    python -m src.network_pivot_tool --trace example.com
"""

from __future__ import annotations

import argparse
import concurrent.futures
import ipaddress
import platform
import re
import socket
import subprocess
import sys
from typing import Dict, List, Optional

try:
    from .network_scanner import scan_host
    from .utils.logging_config import get_logger
    from .utils.output_formatter import save_results
except ImportError:
    from network_scanner import scan_host  # type: ignore
    from utils.logging_config import get_logger  # type: ignore
    from utils.output_formatter import save_results  # type: ignore

log = get_logger("network_pivot_tool")

# A host that answers on any of these is very likely alive.
DISCOVERY_PORTS = [22, 53, 80, 443, 445, 3389, 8080]


def host_is_live(host: str, timeout: float = 0.5) -> bool:
    """Return True if the host answers a TCP connect on any discovery port."""
    for port in DISCOVERY_PORTS:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(timeout)
                if sock.connect_ex((host, port)) == 0:
                    return True
        except OSError:
            continue
    return False


def discover_hosts(network: str, timeout: float = 0.5, workers: int = 100) -> List[Dict]:
    """Sweep a CIDR network and return the hosts that appear to be live."""
    net = ipaddress.ip_network(network, strict=False)
    hosts = [str(ip) for ip in net.hosts()]
    log.info("Discovering live hosts on %s (%d addresses)", network, len(hosts))
    live: List[Dict] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        results = pool.map(lambda h: (h, host_is_live(h, timeout)), hosts)
        for host, alive in results:
            if alive:
                try:
                    name = socket.gethostbyaddr(host)[0]
                except (socket.herror, OSError):
                    name = ""
                live.append({"host": host, "hostname": name, "state": "live"})
    return live


def default_gateway() -> Optional[str]:
    """Best-effort default gateway lookup for Linux, macOS, and Windows."""
    system = platform.system()
    try:
        if system in ("Linux", "Darwin"):
            out = subprocess.run(["ip", "route", "show", "default"], capture_output=True, text=True, timeout=5).stdout
            match = re.search(r"default via (\d+\.\d+\.\d+\.\d+)", out)
            if match:
                return match.group(1)
            out = subprocess.run(["route", "-n", "get", "default"], capture_output=True, text=True, timeout=5).stdout
            match = re.search(r"gateway: (\d+\.\d+\.\d+\.\d+)", out)
            return match.group(1) if match else None
        if system == "Windows":
            out = subprocess.run(["ipconfig"], capture_output=True, text=True, timeout=5).stdout
            match = re.search(r"Default Gateway[^:]*: (\d+\.\d+\.\d+\.\d+)", out)
            return match.group(1) if match else None
    except (OSError, subprocess.SubprocessError) as exc:
        log.debug("Gateway lookup failed: %s", exc)
    return None


def traceroute(target: str, max_hops: int = 20, timeout: int = 30) -> List[Dict]:
    """Run the system traceroute and return parsed hops."""
    system = platform.system()
    command = ["tracert", "-d", "-h", str(max_hops), target] if system == "Windows" else [
        "traceroute", "-n", "-m", str(max_hops), target
    ]
    try:
        out = subprocess.run(command, capture_output=True, text=True, timeout=timeout).stdout
    except (OSError, subprocess.SubprocessError) as exc:
        log.error("Traceroute failed: %s", exc)
        return []
    hops: List[Dict] = []
    for line in out.splitlines():
        match = re.match(r"\s*(\d+)\s+(.*)", line)
        if not match:
            continue
        rest = match.group(2)
        ip_match = re.search(r"(\d+\.\d+\.\d+\.\d+)", rest)
        hops.append({"hop": int(match.group(1)), "address": ip_match.group(1) if ip_match else "*", "detail": rest.strip()})
    return hops


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="NetworkAuditToolkit — network discovery and path analysis")
    parser.add_argument("--network", help="CIDR network to sweep for live hosts, e.g. 192.168.1.0/24")
    parser.add_argument("--trace", metavar="HOST", help="Traceroute to this host")
    parser.add_argument("--gateway", action="store_true", help="Show the default gateway and its open services")
    parser.add_argument("--timeout", type=float, default=0.5, help="Per-host timeout in seconds (default 0.5)")
    parser.add_argument("--output", help="Save discovery results to this file (json/csv/text)")
    parser.add_argument("--format", choices=["text", "json", "csv"], default="text")
    args = parser.parse_args(argv)

    if not (args.network or args.trace or args.gateway):
        parser.error("Provide --network, --trace, or --gateway")

    if args.gateway:
        gateway = default_gateway()
        if gateway:
            print(f"Default gateway: {gateway}")
            for row in scan_host(gateway, [22, 53, 80, 443, 8080]):
                print(f"  {row['port']}/{row['protocol']} open ({row['service']})")
        else:
            print("Could not determine the default gateway on this system.")

    if args.network:
        live = discover_hosts(args.network, args.timeout)
        for row in live:
            suffix = f" ({row['hostname']})" if row["hostname"] else ""
            print(f"{row['host']} live{suffix}")
        print(f"{len(live)} live host(s) found.")
        if args.output:
            save_results(live, args.output, args.format)
            log.info("Saved discovery results to %s", args.output)

    if args.trace:
        hops = traceroute(args.trace)
        for hop in hops:
            print(f"{hop['hop']:>2}  {hop['address']:<15}  {hop['detail']}")
        if not hops:
            print("No hops parsed — traceroute may be unavailable on this system.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
