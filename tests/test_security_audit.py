"""Tests for security_auditor helpers — no external network needed."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.security_auditor import EXPECTED_SECURITY_HEADERS, RISKY_PORTS, render_html  # noqa: E402
from src.utils.output_formatter import format_results  # noqa: E402


def test_risky_ports_have_explanations():
    for port, note in RISKY_PORTS.items():
        assert 1 <= port <= 65535
        assert len(note) > 10


def test_expected_headers_documented():
    assert "Strict-Transport-Security" in EXPECTED_SECURITY_HEADERS
    assert "Content-Security-Policy" in EXPECTED_SECURITY_HEADERS


def test_render_html_contains_findings():
    findings = [{"host": "h", "check": "tls", "severity": "high", "detail": "Certificate expired"}]
    html = render_html(findings, "h")
    assert "Certificate expired" in html
    assert "<html" in html.lower()


def test_format_results_json_roundtrip():
    import json

    rows = [{"host": "127.0.0.1", "port": 22, "protocol": "tcp", "state": "open", "service": "ssh", "banner": ""}]
    parsed = json.loads(format_results(rows, "json"))
    assert parsed[0]["port"] == 22
