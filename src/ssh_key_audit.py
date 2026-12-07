#!/usr/bin/env python3
"""SSH key audit — check your own SSH keys for basic hygiene.

For each private key in a directory (default ~/.ssh) reports:

  * File permissions (flags keys readable by group/others on POSIX systems)
  * Whether the key is protected by a passphrase (tested with ssh-keygen;
    the key material itself is never printed or copied)

It reports file NAMES and status only — never key contents.

Examples:
    python -m src.ssh_key_audit
    python -m src.ssh_key_audit --dir /home/user/.ssh --output keys.json --format json
"""

from __future__ import annotations

import argparse
import os
import shutil
import stat
import subprocess
import sys
from typing import Dict, List, Optional

try:
    from .utils.logging_config import get_logger
    from .utils.output_formatter import save_results
except ImportError:
    from utils.logging_config import get_logger  # type: ignore
    from utils.output_formatter import save_results  # type: ignore

log = get_logger("ssh_key_audit")

NOT_KEYS = {"known_hosts", "known_hosts2", "config", "authorized_keys", "environment", "rc"}


def is_private_key_candidate(filename: str) -> bool:
    """Heuristic: private keys have no extension and are not known config files."""
    if filename in NOT_KEYS or filename.endswith((".pub", ".old", ".bak", "~")):
        return False
    return "." not in filename or filename.startswith("id_")


def permissions_too_open(path: str) -> Optional[bool]:
    """True if group/others have any access. None on non-POSIX systems."""
    if os.name != "posix":
        return None
    mode = stat.S_IMODE(os.stat(path).st_mode)
    return bool(mode & 0o077)


def has_passphrase(path: str) -> Optional[bool]:
    """True if ssh-keygen cannot load the key with an empty passphrase.

    Returns None when ssh-keygen is unavailable or the file is not a key.
    """
    if shutil.which("ssh-keygen") is None:
        return None
    try:
        result = subprocess.run(
            ["ssh-keygen", "-y", "-P", "", "-f", path],
            capture_output=True, timeout=5,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    # Exit 0 with an empty passphrase means the key is UNPROTECTED.
    # Non-zero can mean "has a passphrase" or "not a key" — distinguish by header.
    if result.returncode == 0:
        return False
    try:
        with open(path, "rb") as fh:
            header = fh.read(64)
        return True if b"PRIVATE KEY" in header else None
    except OSError:
        return None


def audit_directory(directory: str) -> List[Dict]:
    """Audit every private-key candidate in *directory*."""
    results: List[Dict] = []
    if not os.path.isdir(directory):
        log.error("Directory not found: %s", directory)
        return results
    for name in sorted(os.listdir(directory)):
        path = os.path.join(directory, name)
        if not os.path.isfile(path) or not is_private_key_candidate(name):
            continue
        too_open = permissions_too_open(path)
        protected = has_passphrase(path)
        issues = []
        if too_open:
            issues.append("permissions allow group/other access (want 600)")
        if protected is False:
            issues.append("no passphrase")
        if protected is None and too_open is None:
            issues.append("could not fully verify on this platform")
        results.append({
            "key_file": name,
            "permissions_too_open": "unknown" if too_open is None else str(too_open),
            "passphrase_protected": "unknown" if protected is None else str(protected),
            "issues": "; ".join(issues) if issues else "ok",
        })
    return results


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="NetworkAuditToolkit — SSH key hygiene audit (your own keys)")
    parser.add_argument("--dir", default=os.path.expanduser("~/.ssh"), help="Directory to audit (default ~/.ssh)")
    parser.add_argument("--output", help="Save results to this file")
    parser.add_argument("--format", choices=["text", "json", "csv"], default="text")
    args = parser.parse_args(argv)

    results = audit_directory(args.dir)
    if args.output:
        save_results(results, args.output, args.format)
        log.info("Saved %d key record(s) to %s", len(results), args.output)
    else:
        if not results:
            print(f"No private key files found in {args.dir}.")
        for row in results:
            print(f"{row['key_file']}: {row['issues']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
