"""Central logging configuration for the toolkit."""

from __future__ import annotations

import logging
import sys

_CONFIGURED = False


def get_logger(name: str = "network_audit_toolkit", level: int = logging.INFO) -> logging.Logger:
    """Return a module logger, configuring the root handler once."""
    global _CONFIGURED
    if not _CONFIGURED:
        handler = logging.StreamHandler(sys.stderr)
        handler.setFormatter(
            logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s", "%H:%M:%S")
        )
        root = logging.getLogger("network_audit_toolkit")
        root.addHandler(handler)
        root.setLevel(level)
        root.propagate = False
        _CONFIGURED = True
    return logging.getLogger(f"network_audit_toolkit.{name}") if name != "network_audit_toolkit" else logging.getLogger(name)
