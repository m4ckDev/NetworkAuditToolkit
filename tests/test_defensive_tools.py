"""Tests for the defensive tools — offline parsers and checks only."""

import sys
from datetime import datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.dns_log_analyzer import analyze, parse_log_line, shannon_entropy  # noqa: E402
from src.rogue_ap_detector import detect, parse_airodump_csv, parse_inventory  # noqa: E402
from src.ssh_key_audit import is_private_key_candidate  # noqa: E402


def test_entropy_bounds():
    assert shannon_entropy("") == 0.0
    assert shannon_entropy("aaaaaa") == 0.0
    assert shannon_entropy("abcd1234") > 2.0


def test_parse_pihole_line():
    rec = parse_log_line("Dec  8 10:00:00 dnsmasq[1]: query[A] example.com from 192.168.1.50")
    assert rec is not None
    assert rec["domain"] == "example.com"
    assert rec["client"] == "192.168.1.50"
    assert rec["qtype"] == "A"


def test_long_label_flagged():
    domain = "a" * 55 + ".example.com"
    recs = [{"client": "10.0.0.5", "domain": domain, "qtype": "A", "timestamp": None}]
    findings = analyze(recs)
    assert any(f["check"] == "long_label" for f in findings)


def test_beacon_detected():
    base = datetime(2026, 12, 8, 0, 0, 0)
    recs = [
        {"client": "10.0.0.5", "domain": "c2.example.net", "qtype": "A",
         "timestamp": base + timedelta(seconds=60 * i)}
        for i in range(12)
    ]
    findings = analyze(recs)
    assert any(f["check"] == "possible_beacon" for f in findings)


AIRODUMP = """BSSID, First time seen, Last time seen, channel, Speed, Privacy, Cipher, Authentication, Power, # beacons, # IV, LAN IP, ID-length, ESSID, Key
AA:BB:CC:DD:EE:FF, 2026-12-08 10:00:00, 2026-12-08 10:05:00, 6, 130, WPA2, CCMP, PSK, -40, 100, 0, 0.0.0.0, 9, MyNetwork,
11:22:33:44:55:66, 2026-12-08 10:01:00, 2026-12-08 10:05:00, 6, 130, OPN, , , -25, 90, 0, 0.0.0.0, 9, MyNetwork,

Station MAC, First time seen, Last time seen, Power, # packets, BSSID, Probed ESSIDs
"""


def test_rogue_ap_flagged():
    survey = parse_airodump_csv(AIRODUMP)
    assert len(survey) == 2
    inventory = parse_inventory("AA:BB:CC:DD:EE:FF,MyNetwork,WPA2\n")
    findings = detect(survey, inventory)
    assert any(f["check"] == "unknown_bssid" for f in findings)


def test_known_ap_clean():
    survey = parse_airodump_csv(AIRODUMP)
    inventory = parse_inventory(
        "AA:BB:CC:DD:EE:FF,MyNetwork,WPA2\n11:22:33:44:55:66,MyNetwork,OPN\n"
    )
    assert detect(survey, inventory) == []


def test_key_candidate_classification():
    assert is_private_key_candidate("id_ed25519")
    assert is_private_key_candidate("id_rsa")
    assert not is_private_key_candidate("id_ed25519.pub")
    assert not is_private_key_candidate("known_hosts")
    assert not is_private_key_candidate("config")
