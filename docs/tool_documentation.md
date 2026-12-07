# Tool Documentation

All tools share three rules:

1. Run them only against systems you own or are authorized to test.
2. Output formats: `text` (default), `json`, `csv` via `--format` / `--output`.
3. Verbosity is controlled by the standard `logging` module (see
   `src/utils/logging_config.py`).

---

## network_scanner.py

Multi-threaded TCP port scanner with banner grabbing, plus best-effort UDP
probes for common services.

| Flag | Meaning |
| --- | --- |
| `--host` | Single host (IP or hostname) |
| `--network` | CIDR range, e.g. `192.168.1.0/24` |
| `--ports` | Comma list and/or ranges (`22,80,443`, `1-1024`). Default: common ports |
| `--timeout` | Seconds per port (default 1.0) |
| `--workers` | Thread pool size (default 100) |
| `--udp` | Also probe common UDP ports |
| `--output` / `--format` | Save results to a file |

Programmatic use:

```python
from src.network_scanner import scan
results = scan(host="192.168.1.1", ports=[22, 80, 443])
```

---

## security_auditor.py

Baseline assessment of one host. Checks:

- **Risky open ports** — services that are commonly misconfigured or legacy
  (SMB, RDP, Telnet, exposed databases, …) with a plain-English note for each
- **HTTP security headers** — HSTS, CSP, X-Content-Type-Options, X-Frame-Options,
  Referrer-Policy; also flags plaintext HTTP and version-leaking Server headers
- **TLS** — certificate expiry (<30 days flagged), hostname/verification
  failures, legacy protocol versions

| Flag | Meaning |
| --- | --- |
| `--host` | Host to audit (required) |
| `--timeout` | Seconds per port (default 1.0) |
| `--report` | Write an HTML report to this path |

Findings are advisory: severity `high` = fix soon, `review` = look at it in
context, `info` = noted for completeness.

---

## network_pivot_tool.py

Discovery and path analysis for the network you are assessing from.

| Flag | Meaning |
| --- | --- |
| `--network` | Sweep a CIDR range for live hosts |
| `--gateway` | Show the default gateway and its open services |
| `--trace HOST` | Traceroute to a host and print parsed hops |
| `--output` / `--format` | Save discovery results |

Despite the historical name, this tool does **discovery only** — it does not
log in to, proxy through, or relay traffic via any discovered host.

---

## persistence_audit.py

Read-only inventory of autostart (persistence) entries on the machine you run
it on: crontabs, autostart folders, systemd user units, LaunchAgents, and
Windows registry Run keys, depending on platform.

| Flag | Meaning |
| --- | --- |
| `--output` / `--format` | Save the inventory (text, json, csv) |

It lists names, registered commands, and locations only — it never modifies
entries and never prints file contents. Review method:
[docs/defensive/persistence-audit.md](defensive/persistence-audit.md).

---

## Defensive scripts

| Script | Input | Flags |
| --- | --- | --- |
| `dns_log_analyzer.py` | `--log` a Pi-hole or generic DNS query log | Long labels, high-entropy labels, TXT-heavy domains, high volume, metronome-regular timing (possible beaconing) |
| `rogue_ap_detector.py` | `--survey` airodump-ng CSV, `--inventory` your AP list | Your SSID on an unknown BSSID; privacy weaker than inventory |
| `ssh_key_audit.py` | `--dir` (default `~/.ssh`) | Keys with group/other-readable permissions; keys with no passphrase |

All three are offline and read-only: they analyze files and folders you point
them at. Background and review method live in [docs/defensive/](defensive/).

---

## utils

- `logging_config.get_logger(name)` — consistent stderr logging across tools
- `output_formatter.format_results(results, fmt)` — render result dicts as
  text, JSON, or CSV
- `output_formatter.save_results(results, path, fmt=None)` — write results to
  disk, inferring format from the file extension
