"""Tests for network_scanner — localhost only, no external network needed."""

import socket
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.network_scanner import expand_targets, parse_ports, scan_host  # noqa: E402


def test_parse_ports_list_and_range():
    assert parse_ports("22,80,443") == [22, 80, 443]
    assert parse_ports("8000-8002") == [8000, 8001, 8002]
    assert parse_ports(None) is None


def test_expand_targets_single_host():
    assert expand_targets("127.0.0.1", None) == ["127.0.0.1"]


def test_expand_targets_network():
    targets = expand_targets(None, "192.0.2.0/30")
    assert targets == ["192.0.2.1", "192.0.2.2"]


def test_scan_finds_open_localhost_port():
    """Open a throwaway listener on localhost and confirm the scanner sees it."""
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    try:
        results = scan_host("127.0.0.1", [port], timeout=1.0)
    finally:
        listener.close()
    assert len(results) == 1
    assert results[0]["port"] == port
    assert results[0]["state"] == "open"


def test_scan_closed_port_returns_nothing():
    # Port 1 on localhost is (practically) never open.
    assert scan_host("127.0.0.1", [1], timeout=0.3) == []
