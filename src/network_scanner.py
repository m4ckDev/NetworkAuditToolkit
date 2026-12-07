#!/usr/bin/env python3
"""Network scanner — TCP/UDP port scanning and service discovery.

Scans hosts and networks you own or are authorized to test, identifies open
ports, and grabs service banners where the service offers one.

Examples:
    python -m src.network_scanner --host 192.168.1.1
    python -m src.network_scanner --network 192.168.1.0/24 --ports 22,80,443
    python -m src.network_scanner --host 10.0.0.5 --output scan.json --format json
"""

from __future__ import annotations

import argparse
import concurrent.futures
import ipaddress
import socket
import sys
from typing import Dict, Iterable, List, Optional

try:
    from .utils.logging_config import get_logger
    from .utils.output_formatter import save_results
except ImportError:  # running as a loose script
    from utils.logging_config import get_logger  # type: ignore
    from utils.output_formatter import save_results  # type: ignore

log = get_logger("network_scanner")

# A pragmatic "top ports" set for quick audits.
COMMON_PORTS: List[int] = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995,
    1723, 3306, 3389, 5432, 5900, 8000, 8080, 8443,
]

# Well-known service names used when no banner is offered.
SERVICE_NAMES: Dict[int, str] = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios-ssn", 143: "imap",
    443: "https", 445: "microsoft-ds", 993: "imaps", 995: "pop3s",
    1723: "pptp", 3306: "mysql", 3389: "rdp", 5432: "postgresql",
    5900: "vnc", 8000: "http-alt", 8080: "http-proxy", 8443: "https-alt",
}

UDP_PROBE_PORTS: List[int] = [53, 67, 68, 69, 123, 161, 500, 514, 520]


def grab_banner(sock: socket.socket, port: int) -> str:
    """Read a service banner if the service sends one; probe HTTP-like ports."""
    try:
        if port in (80, 8000, 8080):
            sock.sendall(b"HEAD / HTTP/1.0\r\nHost: target\r\n\r\n")
        data = sock.recv(1024)
        return data.decode("utf-8", errors="ignore").strip().splitlines()[0][:200] if data else ""
    except (socket.timeout, ConnectionResetError, IndexError, OSError):
        return ""


def scan_tcp_port(host: str, port: int, timeout: float = 1.0) -> Optional[Dict]:
    """Return a result dict if *port* on *host* accepts a TCP connection."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            if sock.connect_ex((host, port)) != 0:
                return None
            banner = grab_banner(sock, port)
        return {
            "host": host,
            "port": port,
            "protocol": "tcp",
            "state": "open",
            "service": SERVICE_NAMES.get(port, "unknown"),
            "banner": banner,
        }
    except OSError as exc:
        log.debug("TCP scan error %s:%s — %s", host, port, exc)
        return None


def scan_udp_port(host: str, port: int, timeout: float = 1.0) -> Optional[Dict]:
    """Best-effort UDP probe: a response means open; silence is inconclusive."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.sendto(b"\x00", (host, port))
            try:
                data, _ = sock.recvfrom(1024)
            except socket.timeout:
                return None
        return {
            "host": host,
            "port": port,
            "protocol": "udp",
            "state": "open",
            "service": SERVICE_NAMES.get(port, "unknown"),
            "banner": data[:100].decode("utf-8", errors="ignore").strip(),
        }
    except OSError as exc:
        log.debug("UDP scan error %s:%s — %s", host, port, exc)
        return None


def expand_targets(host: Optional[str], network: Optional[str]) -> List[str]:
    """Resolve --host / --network arguments into a list of IP addresses."""
    targets: List[str] = []
    if host:
        try:
            targets.append(socket.gethostbyname(host))
        except socket.gaierror as exc:
            raise ValueError(f"Cannot resolve host {host!r}: {exc}") from exc
    if network:
        net = ipaddress.ip_network(network, strict=False)
        targets.extend(str(ip) for ip in net.hosts())
    return targets


def scan_host(host: str, ports: Iterable[int], timeout: float = 1.0, workers: int = 100,
              udp: bool = False) -> List[Dict]:
    """Scan one host across *ports* using a thread pool."""
    results: List[Dict] = []
    ports = list(ports)
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(scan_tcp_port, host, p, timeout): p for p in ports}
        if udp:
            futures.update({pool.submit(scan_udp_port, host, p, timeout): p for p in UDP_PROBE_PORTS})
        for future in concurrent.futures.as_completed(futures):
            result = future.result()
            if result:
                results.append(result)
    return sorted(results, key=lambda r: (r["port"], r["protocol"]))


def scan(host: Optional[str] = None, network: Optional[str] = None,
         ports: Optional[List[int]] = None, timeout: float = 1.0,
         workers: int = 100, udp: bool = False) -> List[Dict]:
    """Scan one host or every host in a network. Returns a flat result list."""
    targets = expand_targets(host, network)
    if not targets:
        raise ValueError("Provide --host or --network")
    ports = ports or COMMON_PORTS
    all_results: List[Dict] = []
    for target in targets:
        log.info("Scanning %s (%d ports)", target, len(ports))
        all_results.extend(scan_host(target, ports, timeout, workers, udp))
    return all_results


def parse_ports(value: Optional[str]) -> Optional[List[int]]:
    if not value:
        return None
    ports: List[int] = []
    for part in value.split(","):
        part = part.strip()
        if "-" in part:
            start, end = part.split("-", 1)
            ports.extend(range(int(start), int(end) + 1))
        elif part:
            ports.append(int(part))
    return sorted(set(p for p in ports if 1 <= p <= 65535))


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="NetworkAuditToolkit — port scanner and service discovery")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--host", help="Single host (IP or hostname) to scan")
    group.add_argument("--network", help="CIDR network to scan, e.g. 192.168.1.0/24")
    parser.add_argument("--ports", help="Comma list / ranges, e.g. 22,80,443 or 1-1024 (default: common ports)")
    parser.add_argument("--timeout", type=float, default=1.0, help="Per-port timeout in seconds (default 1.0)")
    parser.add_argument("--workers", type=int, default=100, help="Thread pool size (default 100)")
    parser.add_argument("--udp", action="store_true", help="Also probe common UDP ports")
    parser.add_argument("--output", help="Save results to this file")
    parser.add_argument("--format", choices=["text", "json", "csv"], default="text", help="Output format")
    args = parser.parse_args(argv)

    try:
        results = scan(args.host, args.network, parse_ports(args.ports), args.timeout, args.workers, args.udp)
    except ValueError as exc:
        log.error("%s", exc)
        return 2

    if args.output:
        save_results(results, args.output, args.format)
        log.info("Saved %d result(s) to %s", len(results), args.output)
    else:
        for row in results:
            banner = f" — {row['banner']}" if row["banner"] else ""
            print(f"{row['host']}:{row['port']}/{row['protocol']} open ({row['service']}){banner}")
        if not results:
            print("No open ports found.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
