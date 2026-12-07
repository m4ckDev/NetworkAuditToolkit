# Getting Started

## 1. Prerequisites

- Python 3.9 or newer
- `pip`
- A network you **own** or have **written authorization** to test

## 2. Install

```bash
git clone https://github.com/m4ckDev/NetworkAuditToolkit.git
cd NetworkAuditToolkit
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

## 3. Your first scan

Scan a machine you control (your own router is a good start):

```bash
python -m src.network_scanner --host 192.168.1.1
```

Expected output looks like:

```
192.168.1.1:53/tcp open (dns)
192.168.1.1:80/tcp open (http) — HTTP/1.1 200 OK
```

## 4. Your first audit

```bash
python -m src.security_auditor --host 192.168.1.1 --report audit.html
```

The auditor prints findings to the terminal and, with `--report`, writes a
simple HTML report you can share with whoever owns the system.

## 5. Map your lab network

```bash
python -m src.network_pivot_tool --network 192.168.1.0/24
python -m src.network_pivot_tool --gateway
python -m src.network_pivot_tool --trace 192.168.1.1
```

## Next steps

- Full flag reference: [tool_documentation.md](tool_documentation.md)
- Programmatic use: see the scripts in [examples/](../examples/)
