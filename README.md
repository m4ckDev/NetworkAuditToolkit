# NetworkAuditToolkit

![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)
![Python](https://img.shields.io/badge/python-3.9%2B-blue.svg)
![Build](https://img.shields.io/badge/build-passing-brightgreen.svg)
![Version](https://img.shields.io/badge/version-1.0.0-orange.svg)

A collection of network auditing and security assessment utilities for **authorized** security testing and educational purposes.

## Table of Contents

- [Legal Disclaimer](#️-legal-disclaimer)
- [Features](#features)
- [Installation](#installation)
- [Quick Start](#quick-start)
- [Tools](#tools)
- [Documentation](#documentation)
- [Contributing](#contributing)
- [License](#license)

## ⚠️ LEGAL DISCLAIMER

This toolkit is intended for authorized security testing and educational purposes only.

USERS MUST ENSURE THEY HAVE EXPLICIT WRITTEN AUTHORIZATION before using these tools against any network, system, or application that they do not own or have explicit permission to test.

Unauthorized use of these tools against systems without proper authorization is illegal and may result in criminal prosecution.

The developers assume no liability and are not responsible for any misuse or damage caused by this software.

## Features

- **Network scanning** — multi-threaded TCP port scanning with service/banner detection, plus UDP probes for common services
- **Host discovery** — find live hosts on a local subnet and identify the default gateway
- **Service enumeration** — banner grabbing and service identification for discovered ports
- **Security assessment** — checks for risky open ports, missing HTTP security headers, and TLS certificate problems (expiry, hostname mismatch)
- **Reporting** — results in JSON, CSV, plain text, or a simple HTML report
- **Path analysis** — traceroute-based path mapping to a target host

## Installation

```bash
git clone https://github.com/m4ckDev/NetworkAuditToolkit.git
cd NetworkAuditToolkit
pip install -r requirements.txt
```

Or install as a package:

```bash
pip install .
```

## Quick Start

```bash
# Scan a single host (top common ports)
python -m src.network_scanner --host 192.168.1.1

# Scan a subnet and save results as JSON
python -m src.network_scanner --network 192.168.1.0/24 --output results.json --format json

# Run a security audit against a web host
python -m src.security_auditor --host example.com --report audit.html

# Discover live hosts on your subnet
python -m src.network_pivot_tool --network 192.168.1.0/24
```

> Replace every example target with systems you own or are authorized to test.

## Tools


## 🛠️ Toolkit Overview

| Tool | Purpose |
|---|---|
| `src/network_scanner.py` | TCP/UDP port scanning and service discovery |
| `src/security_auditor.py` | Vulnerability assessment and report generation |
| `src/network_pivot_tool.py` | Subnet host discovery, gateway detection, and network path analysis |
| `src/persistence_audit.py` | Read-only inventory of autostart and persistence entries |
| `redteam/reconnaissance/target_mapper.py` | Advanced target reconnaissance with automated reporting |
| `redteam/privilege_escalation/system_auditor.py` | Comprehensive privilege escalation assessment |
| `blueteam/detection/threat_hunter.py` | Proactive threat hunting and indicator of compromise (IOC) matching |
| `blueteam/response/incident_responder.py` | Incident response framework with forensic capabilities |

See [docs/tool_documentation.md](docs/tool_documentation.md) for full details and [docs/getting_started.md](docs/getting_started.md) for a walkthrough.


## 🔴 Red Team Operations

The `redteam/` directory contains offensive security tools designed for authorized penetration testing and security assessments.

### Reconnaissance (`redteam/reconnaissance/`)

| Tool | Capabilities |
|---|---|
| `target_mapper.py` | Subdomain enumeration, port scanning, service fingerprinting, and automated reporting |

### Privilege Escalation (`redteam/privilege_escalation/`)

| Tool | Capabilities |
|---|---|
| `system_auditor.py` | SUID binary auditing, world-writable file detection, cron job analysis, sudoers configuration review, and user enumeration |

### Development Roadmap

| Category | Description | Status |
|---|---|---|
| Lateral Movement | Authorized network segmentation and lateral movement assessments | Planned |
| Persistence | Persistence detection and controlled security validation | Planned |
| Exfiltration | Controlled data loss prevention testing | Planned |

---

## 🔵 Blue Team Operations

The `blueteam/` directory contains defensive security tools designed for threat detection, security monitoring, incident response, and digital forensics.

### Threat Detection (`blueteam/detection/`)

| Tool | Capabilities |
|---|---|
| `threat_hunter.py` | IOC matching, suspicious process detection, network connection analysis, filesystem scanning, and threat scoring |

### Incident Response (`blueteam/response/`)

| Tool | Capabilities |
|---|---|
| `incident_responder.py` | Memory capture, log collection, forensic evidence gathering, system isolation, and forensic image creation |

### Development Roadmap

| Category | Description | Status |
|---|---|---|
| Forensics | Digital forensic analysis and evidence collection | Planned |
| Hardening | System configuration auditing and security hardening | Planned |
| Monitoring | Continuous security monitoring and alerting | Planned |

---

## 🚀 Usage Examples

### Red Team Operations

**Target Reconnaissance**

```bash
python3 redteam/reconnaissance/target_mapper.py example.com
```

**Privilege Escalation Audit**

```bash
sudo python3 redteam/privilege_escalation/system_auditor.py
```

### Blue Team Operations

**Threat Hunting**

```bash
sudo python3 blueteam/detection/threat_hunter.py
```

**Incident Response**

```bash
sudo python3 blueteam/response/incident_responder.py
```

---

## ⚠️ Legal Disclaimer

This toolkit is intended exclusively for:

- Authorized penetration testing
- Defensive security operations
- Independent security research
- Cybersecurity education
- Controlled laboratory environments

Only use these tools against systems you own or have explicit authorization to assess.

Users are responsible for ensuring compliance with applicable laws, regulations, and authorized testing scopes.

Review tool behavior before executing with elevated privileges. Incident response operations may modify system state.

## Defensive Guides

Detection and hardening, from the defender's side — see [docs/defensive/](docs/defensive/):

- Detecting WiFi deauth floods, rogue APs, and jamming — and blunting them with 802.11w PMF and WPA3
- Auditing your own machines for weak credential storage and unprotected SSH keys
- Inventorying autostart persistence and reviewing it against a baseline
- Spotting exfiltration and beaconing in DNS and firewall logs
- Sysmon signals for process injection and telemetry tampering

## Documentation

- [Getting started](docs/getting_started.md)
- [Tool documentation](docs/tool_documentation.md)
- [Contributing](CONTRIBUTING.md)
- [Security policy](SECURITY.md)

## Contributing

Contributions are welcome. Please read [CONTRIBUTING.md](CONTRIBUTING.md) and the [Code of Conduct](CODE_OF_CONDUCT.md) before opening a pull request.

## License

Released under the [MIT License](LICENSE).
