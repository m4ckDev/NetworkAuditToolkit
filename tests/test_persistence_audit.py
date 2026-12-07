"""Tests for persistence_audit parsing — pure functions, no system changes."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.persistence_audit import parse_crontab  # noqa: E402

SAMPLE = """# a comment line
PATH=/usr/local/bin
@reboot /home/user/scripts/backup.sh
*/15 * * * * /usr/bin/python3 /opt/check.py
not a cron line
"""


def test_parse_crontab_extracts_jobs():
    entries = parse_crontab(SAMPLE, "user crontab")
    assert len(entries) == 2
    assert entries[0]["name"] == "@reboot"
    assert "backup.sh" in entries[0]["detail"]
    assert entries[1]["detail"].endswith("/opt/check.py")


def test_parse_crontab_empty():
    assert parse_crontab("", "user crontab") == []
    assert parse_crontab("# only comments\n", "user crontab") == []
