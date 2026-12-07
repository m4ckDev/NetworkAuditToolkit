#!/usr/bin/env python3
"""Security auditor — baseline checks for a host you own or may test.

Checks performed:
  * Open ports that commonly expose risky or legacy services
  * HTTP security response headers (for web services)
  * TLS certificate validity: expiry, hostname match, protocol version
  * Services offering plaintext authentication (FTP, Telnet, HTTP)

Findings are advisory. A flagged item means "review this", not "this is
exploitable" — confirm each finding in context before acting on it.

Examples:
    python -m src.security_auditor --host example.com
    python -m src.security_auditor --host 192.168.1.10 --report audit.html
"""

from __future__ import annotations

import argparse
import socket
import ssl
import sys
from datetime import datetime, timezone
from typing import Dict, List, Optional

try:
    import requests
except ImportError:  # requests is a hard dependency of the toolkit; fail clearly
    requests = None  # type: ignore

try:
    from .network_scanner import COMMON_PORTS, scan_host
    from .utils.logging_config import get_logger
except ImportError:
    from network_scanner import COMMON_PORTS, scan_host  # type: ignore
    from utils.logging_config import get_logger  # type: ignore

log = get_logger("security_auditor")

RISKY_PORTS: Dict[int, str] = {
    21: "FTP sends credentials in plaintext; prefer SFTP/FTPS.",
    23: "Telnet is plaintext and legacy; prefer SSH.",
    69: "TFTP has no authentication; restrict to isolated provisioning networks.",
    111: "RPCBind has a history of abuse in reflection attacks; restrict exposure.",
    135: "MS-RPC should not be exposed beyond trusted segments.",
    139: "NetBIOS session service is legacy; disable where unused.",
    445: "SMB must be patched and restricted; exposed SMB is a common ransomware path.",
    1433: "MSSQL should not be directly reachable from untrusted networks.",
    3306: "MySQL should not be directly reachable from untrusted networks.",
    3389: "RDP is heavily targeted; require VPN/MFA in front of it.",
    5432: "PostgreSQL should not be directly reachable from untrusted networks.",
    5900: "VNC is often weakly authenticated; tunnel it or disable it.",
    6379: "Redis is unauthenticated by default; never expose it directly.",
    27017: "MongoDB has shipped unauthenticated in the past; verify access controls.",
}

EXPECTED_SECURITY_HEADERS: Dict[str, str] = {
    "Strict-Transport-Security": "Forces HTTPS in browsers (HSTS).",
    "Content-Security-Policy": "Restricts content sources; mitigates XSS impact.",
    "X-Content-Type-Options": "Prevents MIME sniffing (expected value: nosniff).",
    "X-Frame-Options": "Clickjacking protection for legacy browsers.",
    "Referrer-Policy": "Controls how much referrer information leaks.",
}


def finding(check: str, severity: str, detail: str, host: str) -> Dict:
    return {"host": host, "check": check, "severity": severity, "detail": detail}


def check_risky_ports(host: str, timeout: float = 1.0) -> List[Dict]:
    """Scan the common port set and flag known-risky services."""
    open_ports = scan_host(host, COMMON_PORTS, timeout=timeout)
    findings = [
        finding("open_port", "review", f"Port {row['port']} ({row['service']}) is open. {RISKY_PORTS[row['port']]}", host)
        for row in open_ports
        if row["port"] in RISKY_PORTS
    ]
    log.info("%s: %d open port(s), %d risky", host, len(open_ports), len(findings))
    return findings


def check_http_headers(host: str, timeout: float = 5.0) -> List[Dict]:
    """Fetch the site over HTTPS (falling back to HTTP) and review headers."""
    if requests is None:
        return [finding("http_headers", "info", "requests library not installed; header check skipped.", host)]
    url = None
    response = None
    for scheme in ("https", "http"):
        try:
            response = requests.get(f"{scheme}://{host}", timeout=timeout, allow_redirects=True)
            url = response.url
            break
        except requests.RequestException:
            continue
    if response is None:
        return [finding("http_headers", "info", "No HTTP/HTTPS service responded.", host)]

    findings: List[Dict] = []
    if url and url.startswith("http://"):
        findings.append(finding("http_headers", "review", "Site is served over plaintext HTTP.", host))
    for header, why in EXPECTED_SECURITY_HEADERS.items():
        if header not in response.headers:
            findings.append(finding("http_headers", "review", f"Missing {header}: {why}", host))
    server = response.headers.get("Server")
    if server and any(ch.isdigit() for ch in server):
        findings.append(finding("http_headers", "info", f"Server header discloses version detail: {server}", host))
    return findings


def check_tls(host: str, port: int = 443, timeout: float = 5.0) -> List[Dict]:
    """Validate the TLS certificate: expiry, hostname match, protocol."""
    findings: List[Dict] = []
    context = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with context.wrap_socket(raw, server_hostname=host) as tls:
                cert = tls.getpeercert()
                version = tls.version()
        if version and version in ("TLSv1", "TLSv1.1"):
            findings.append(finding("tls", "review", f"Legacy protocol negotiated: {version}. Require TLS 1.2+.", host))
        not_after = cert.get("notAfter")
        if not_after:
            expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            days = (expiry - datetime.now(timezone.utc)).days
            if days < 0:
                findings.append(finding("tls", "high", f"Certificate expired {abs(days)} day(s) ago.", host))
            elif days < 30:
                findings.append(finding("tls", "review", f"Certificate expires in {days} day(s).", host))
    except ssl.SSLCertVerificationError as exc:
        findings.append(finding("tls", "high", f"Certificate verification failed: {exc.verify_message}", host))
    except (OSError, ssl.SSLError) as exc:
        findings.append(finding("tls", "info", f"No TLS service on port {port} ({exc.__class__.__name__}).", host))
    return findings


def audit(host: str, timeout: float = 1.0) -> List[Dict]:
    """Run all checks against *host* and return a flat findings list."""
    target = socket.gethostbyname(host)
    log.info("Auditing %s (%s)", host, target)
    findings: List[Dict] = []
    findings.extend(check_risky_ports(target, timeout))
    findings.extend(check_http_headers(host))
    findings.extend(check_tls(host))
    return findings


def render_html(findings: List[Dict], host: str) -> str:
    """Render findings as a small standalone HTML report (jinja2 if present)."""
    try:
        from jinja2 import Template

        template = Template(
            "<!DOCTYPE html><html><head><meta charset='utf-8'>"
            "<title>Security Audit — {{ host }}</title></head><body>"
            "<h1>Security Audit: {{ host }}</h1>"
            "<p>{{ findings|length }} finding(s). Advisory only — verify each item in context.</p>"
            "<table border='1' cellspacing='0' cellpadding='6'>"
            "<tr><th>Check</th><th>Severity</th><th>Detail</th></tr>"
            "{% for f in findings %}<tr><td>{{ f.check }}</td><td>{{ f.severity }}</td><td>{{ f.detail }}</td></tr>{% endfor %}"
            "</table></body></html>"
        )
        return template.render(findings=findings, host=host)
    except ImportError:
        rows = "".join(
            f"<tr><td>{f['check']}</td><td>{f['severity']}</td><td>{f['detail']}</td></tr>" for f in findings
        )
        return (
            "<!DOCTYPE html><html><head><meta charset='utf-8'>"
            f"<title>Security Audit — {host}</title></head><body>"
            f"<h1>Security Audit: {host}</h1><table border='1'>{rows}</table></body></html>"
        )


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="NetworkAuditToolkit — baseline security auditor")
    parser.add_argument("--host", required=True, help="Host (IP or hostname) you own or are authorized to test")
    parser.add_argument("--timeout", type=float, default=1.0, help="Per-port timeout in seconds (default 1.0)")
    parser.add_argument("--report", help="Write an HTML report to this path")
    args = parser.parse_args(argv)

    try:
        findings = audit(args.host, args.timeout)
    except (socket.gaierror, OSError) as exc:
        log.error("Audit failed: %s", exc)
        return 2

    if not findings:
        print(f"{args.host}: no findings. Baseline checks passed.")
    for f in findings:
        print(f"[{f['severity'].upper():6}] {f['check']}: {f['detail']}")

    if args.report:
        with open(args.report, "w", encoding="utf-8") as fh:
            fh.write(render_html(findings, args.host))
        log.info("Report written to %s", args.report)
    return 0


if __name__ == "__main__":
    sys.exit(main())
