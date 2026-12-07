"""Format and save scan/audit results as text, JSON, or CSV."""

from __future__ import annotations

import csv
import io
import json
from typing import Any, Dict, List


def format_results(results: List[Dict[str, Any]], fmt: str = "text") -> str:
    """Render a list of result dictionaries in the requested format."""
    fmt = fmt.lower()
    if fmt == "json":
        return json.dumps(results, indent=2, default=str)
    if fmt == "csv":
        if not results:
            return ""
        # Flatten one level: nested dicts become JSON strings so CSV stays rectangular.
        flat = [
            {k: (json.dumps(v, default=str) if isinstance(v, (dict, list)) else v) for k, v in row.items()}
            for row in results
        ]
        buffer = io.StringIO()
        writer = csv.DictWriter(buffer, fieldnames=list(flat[0].keys()))
        writer.writeheader()
        writer.writerows(flat)
        return buffer.getvalue()
    if fmt == "text":
        lines = []
        for row in results:
            lines.append(", ".join(f"{k}={v}" for k, v in row.items()))
        return "\n".join(lines)
    raise ValueError(f"Unsupported format: {fmt!r} (use text, json, or csv)")


def save_results(results: List[Dict[str, Any]], path: str, fmt: str | None = None) -> str:
    """Write results to *path*. Format is inferred from the extension unless given."""
    if fmt is None:
        fmt = path.rsplit(".", 1)[-1].lower() if "." in path else "text"
        if fmt not in ("json", "csv", "txt"):
            fmt = "text"
        if fmt == "txt":
            fmt = "text"
    content = format_results(results, fmt)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(content)
    return path
