# Network Packet & PCAP Forensic Analyzer (PacketScope)

A pure-Python defensive network forensics tool for decoding libpcap (`.pcap`) captures, summarizing protocol and conversation telemetry, detecting reconnaissance/DoS/exfiltration anomalies, and exporting SOC triage reports — with **no Npcap or OS packet-capture driver required**.

## Architecture

```mermaid
flowchart LR
    A[.pcap Upload or Lab Capture] --> B[Pure-Python libpcap Binary Parser]
    B --> C[L2-L7 Decoder: Ethernet, IPv4, TCP, UDP, ICMP, DNS, HTTP, TLS]
    C --> D[Traffic Telemetry & Anomaly Detection Engine]
    D --> E[MITRE ATT&CK Findings & Hex/ASCII Inspector]
    E --> F[FastAPI REST API & Dark SOC Web UI]
    E --> G[CLI Markdown & JSON Forensic Reports]
```

## Features

- **Pure-Python libpcap Parser**: Reads standard Wireshark / `tcpdump` `.pcap` files (little-endian or big-endian, microsecond or nanosecond timestamps) using only Python's standard library.
- **Multi-Layer Protocol Decoding**: Decodes Ethernet II (including 802.1Q VLAN), IPv4, TCP flags (`SYN`/`ACK`/`RST`/`FIN`/`PSH`/`URG`), UDP, ICMP, RFC-1035 DNS queries/responses, HTTP request/response headers, and TLS record detection.
- **Defensive Anomaly Detection Rules**:
  - `NET-001` (`T1046`): TCP SYN port scan detection (many distinct destination ports probed by one source IP)
  - `NET-002` (`T1498.001`): Unbalanced TCP SYN burst / half-open flood detection
  - `NET-003` (`T1071.004`): High-entropy or oversized DNS queries (DNS tunneling / exfiltration indicators)
  - `NET-004` (`T1552`): Cleartext credentials (`Authorization` headers or password parameters) over unencrypted HTTP
  - `NET-005` (`T1595.002`): Automated vulnerability scanner User-Agents (`Nikto`, `sqlmap`, `Nmap`, etc.)
  - `NET-006` (`T1190`): Sensitive web path and traversal probing (`/.env`, `/wp-login`, `/admin`, `../`)
- **Interactive Packet Workbench**: Filterable packet table, click-to-inspect **Hex & ASCII frame dump**, protocol distribution breakdown, top talkers/conversations, and one-click Markdown/JSON report export.

## Quick start

Requires Python 3.10 or later.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
uvicorn app:app --reload
```

Open `http://127.0.0.1:8000` in your browser (OpenAPI docs at `http://127.0.0.1:8000/docs`).

## CLI usage

Analyze a `.pcap` capture from the terminal:

```powershell
python analyze_pcap.py samples/03_dns_tunnel_and_cleartext_http.pcap --md-out reports/sample_pcap_report.md
```

Regenerate the synthetic Wireshark-compatible sample `.pcap` files:

```powershell
python generate_samples.py
```

## Built-in lab captures

| Sample | Scenario | Key Detections |
|---|---|---|
| `01_normal_browsing.pcap` | Routine DNS, completed TLS handshake, ICMP echo | Low Risk (baseline) |
| `02_port_scan_and_syn_burst.pcap` | 17-port TCP SYN scan + half-open SYN burst on port 80 | `NET-001`, `NET-002` |
| `03_dns_tunnel_and_cleartext_http.pcap` | High-entropy TXT DNS queries + Nikto/sqlmap HTTP creds | `NET-003`–`NET-006` |

## Running tests

```powershell
python -m pytest -v
```

## Scope and limitations

This project analyzes standard `.pcap` files offline (if using Wireshark's newer `.pcapng` format, export via **File -> Save As -> Wireshark/tcpdump - pcap**). Encrypted TLS payloads are not decrypted, and heuristic thresholds should always be corroborated against firewall, IDS, and endpoint logs before blocking hosts.
