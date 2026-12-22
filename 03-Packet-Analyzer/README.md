<div align="center">

<!-- Animated Pixel-Art Hero Banner -->
<img src="assets/packetscope-banner.svg" alt="PacketScope — Pure-Python Network Packet & PCAP Forensic Analyzer" width="100%" />

<br />

<h3>Pure-Python defensive network forensics — decode <code>.pcap</code> captures, hunt L2–L7 anomalies, and export SOC triage reports with zero OS drivers.</h3>

<!-- Status & Tech Badges -->
<p>
  <img src="https://img.shields.io/badge/Python-3.10%2B-0D1424?style=flat-square&logo=python&logoColor=00F0FF&labelColor=070B14" alt="Python 3.10+" />
  <img src="https://img.shields.io/badge/Parser-Pure%20stdlib-0D1424?style=flat-square&logo=binary&logoColor=34D399&labelColor=070B14" alt="Pure Python stdlib" />
  <img src="https://img.shields.io/badge/Driver-No%20Npcap%20Required-0D1424?style=flat-square&logo=wireshark&logoColor=22D3EE&labelColor=070B14" alt="No Npcap Required" />
  <img src="https://img.shields.io/badge/Web%20UI-FastAPI%20Dark%20SOC-0D1424?style=flat-square&logo=fastapi&logoColor=34D399&labelColor=070B14" alt="FastAPI Dark SOC UI" />
  <img src="https://img.shields.io/badge/Mappings-MITRE%20ATT%26CK-0D1424?style=flat-square&logo=target&logoColor=FBBF24&labelColor=070B14" alt="MITRE ATT&CK Mapped" />
  <img src="https://img.shields.io/badge/Tests-pytest-0D1424?style=flat-square&logo=pytest&logoColor=FB7185&labelColor=070B14" alt="pytest" />
</p>

<!-- Quick Section Jump Links -->
<p>
  <a href="#-why-packetscope">Overview</a> •
  <a href="#-architecture">Architecture</a> •
  <a href="#-protocol-decoding--workbench">Capabilities</a> •
  <a href="#-anomaly-detection-rules">Detections</a> •
  <a href="#-quick-start">Quick Start</a> •
  <a href="#-cli-usage">CLI</a> •
  <a href="#-built-in-lab-captures">Lab Captures</a> •
  <a href="#-scope--limitations">Scope</a>
</p>

</div>

<img src="assets/packetscope-divider.svg" alt="" width="100%" />

## ◈ Why PacketScope?

Traditional packet analysis workflows often require privileged capture drivers, heavy GUI tooling, or manual filtering before an analyst can isolate a single suspicious flow. **PacketScope** processes standard `libpcap` (`.pcap`) files completely offline using Python's standard library for binary parsing—making triage fast, portable, and safe to inspect untrusted captures.

| Pillar | What You Get |
| :--- | :--- |
| **Zero-Driver Parsing** | Reads Wireshark / `tcpdump` `.pcap` captures directly in pure Python — **no Npcap, WinPcap, or OS capture driver required**. |
| **Full L2–L7 Visibility** | Decodes frame headers through application indicators alongside protocol distribution, top talkers, conversations, and raw **Hex & ASCII** dumps. |
| **SOC-Ready Triage** | Maps reconnaissance, flood, tunneling, credential leak, and web probing indicators to **MITRE ATT&CK** and exports Markdown/JSON forensic reports. |

<img src="assets/packetscope-divider.svg" alt="" width="100%" />

## ◈ Architecture

<div align="center">
  <img src="assets/packetscope-pipeline.svg" alt="PacketScope Animated Forensic Pipeline" width="100%" />
</div>

<br />

<details>
<summary><b>▸ Expand Editable Mermaid Flow Diagram</b></summary>

<br />

```mermaid
flowchart LR
    A[.pcap Upload or Lab Capture] --> B[Pure-Python libpcap Binary Parser]
    B --> C[L2-L7 Decoder: Ethernet, IPv4, TCP, UDP, ICMP, DNS, HTTP, TLS]
    C --> D[Traffic Telemetry & Anomaly Detection Engine]
    D --> E[MITRE ATT&CK Findings & Hex/ASCII Inspector]
    E --> F[FastAPI REST API & Dark SOC Web UI]
    E --> G[CLI Markdown & JSON Forensic Reports]
```

</details>

<img src="assets/packetscope-divider.svg" alt="" width="100%" />

## ◈ Protocol Decoding & Workbench

### Binary `libpcap` Parser
* Reads standard Wireshark / `tcpdump` `.pcap` files using **only Python's standard library**
* Handles both **little-endian** and **big-endian** capture byte orders
* Supports both **microsecond** and **nanosecond** timestamp resolutions

### Multi-Layer Protocol Stack (`L2–L7`)

| Layer | Protocols & Fields Decoded |
| :--- | :--- |
| **Layer 2 (Data Link)** | Ethernet II framing, including **802.1Q VLAN** tagging |
| **Layer 3 (Network)** | **IPv4** addressing & headers, **ICMP** echo/control traffic |
| **Layer 4 (Transport)** | **TCP** flags (`SYN` / `ACK` / `RST` / `FIN` / `PSH` / `URG`), **UDP** datagrams |
| **Layer 7 (Application)** | **RFC-1035 DNS** queries/responses, **HTTP** request/response headers, **TLS** record detection |

### Interactive Packet Workbench (Web UI)
* **Filterable packet table** for rapid flow and anomaly pivoting
* **Click-to-inspect Hex & ASCII frame dump** for byte-level verification
* **Protocol distribution breakdown** and **top talkers / conversations** telemetry
* **One-click Markdown & JSON report export** for incident tickets and handoffs

<img src="assets/packetscope-divider.svg" alt="" width="100%" />

## ◈ Anomaly Detection Rules

<div align="center">
  <img src="assets/packetscope-detections.svg" alt="PacketScope Animated MITRE ATT&CK Detection Matrix" width="100%" />
</div>

<br />

| Rule ID | MITRE ATT&CK | Detection | Indicator / Trigger Scope |
| :---: | :---: | :--- | :--- |
| `NET-001` | `T1046` | **TCP SYN Port Scan** | Many distinct destination ports probed by a single source IP |
| `NET-002` | `T1498.001` | **Half-Open SYN Burst** | Unbalanced TCP SYN burst / half-open flood behavior |
| `NET-003` | `T1071.004` | **DNS Tunneling / Exfil** | High-entropy or oversized DNS queries (including TXT abuse patterns) |
| `NET-004` | `T1552` | **Cleartext Credentials** | `Authorization` headers or password parameters sent over unencrypted HTTP |
| `NET-005` | `T1595.002` | **Automated Web Scanners** | Scanner User-Agents (`Nikto`, `sqlmap`, `Nmap`, etc.) |
| `NET-006` | `T1190` | **Web Path & Traversal** | Sensitive path and traversal probing (`/.env`, `/wp-login`, `/admin`, `../`) |

<img src="assets/packetscope-divider.svg" alt="" width="100%" />

## ◈ Quick Start

> **Prerequisite:** Python **3.10** or later. No Npcap or system packet-capture driver is needed.

### Windows (PowerShell)

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
uvicorn app:app --reload
```

<details>
<summary><b>▸ macOS / Linux (bash / zsh)</b></summary>

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
uvicorn app:app --reload
```

</details>

Once running, open:
* **Dark SOC Web UI:** `http://127.0.0.1:8000`
* **Interactive OpenAPI Docs:** `http://127.0.0.1:8000/docs`

<img src="assets/packetscope-divider.svg" alt="" width="100%" />

## ◈ CLI Usage

Run offline forensic triage straight from the terminal and export a Markdown report:

```powershell
python analyze_pcap.py samples/03_dns_tunnel_and_cleartext_http.pcap --md-out reports/sample_pcap_report.md
```

Check available CLI options (including JSON report output flags):

```powershell
python analyze_pcap.py --help
```

Regenerate the built-in synthetic Wireshark-compatible `.pcap` lab captures:

```powershell
python generate_samples.py
```

<img src="assets/packetscope-divider.svg" alt="" width="100%" />

## ◈ Built-in Lab Captures

Validate detections out of the box using the three included synthetic captures under `samples/`:

| Sample Capture | Simulated Scenario | Key Detections |
| :--- | :--- | :---: |
| `01_normal_browsing.pcap` | Routine DNS, completed TLS handshake, ICMP echo | `Low Risk` *(baseline)* |
| `02_port_scan_and_syn_burst.pcap` | 17-port TCP SYN scan + half-open SYN burst on port 80 | `NET-001`, `NET-002` |
| `03_dns_tunnel_and_cleartext_http.pcap` | High-entropy TXT DNS queries + Nikto/sqlmap HTTP credentials | `NET-003` – `NET-006` |

<details>
<summary><b>▸ Quick Commands to Test the Other Lab Captures</b></summary>

```powershell
python analyze_pcap.py samples/01_normal_browsing.pcap
python analyze_pcap.py samples/02_port_scan_and_syn_burst.pcap
```

</details>

<img src="assets/packetscope-divider.svg" alt="" width="100%" />

## ◈ Running Tests

Execute the test suite with verbose output:

```powershell
python -m pytest -v
```

<img src="assets/packetscope-divider.svg" alt="" width="100%" />

## ◈ Core Entrypoints

```text
PacketScope/
├── app.py                   # FastAPI backend & Dark SOC Web UI server
├── analyze_pcap.py          # CLI forensic analyzer & report exporter
├── generate_samples.py      # Synthetic Wireshark-compatible .pcap generator
├── requirements.txt         # Python dependencies
├── samples/                 # Built-in lab captures (01..03 *.pcap)
├── reports/                 # Generated Markdown / JSON triage reports
└── assets/                  # Animated pixel-art SVG README graphics
```

<img src="assets/packetscope-divider.svg" alt="" width="100%" />

## ◈ Scope & Limitations

> [!NOTE]
> **`.pcapng` conversion:** PacketScope analyzes standard `.pcap` files offline. If your capture is saved in Wireshark's newer `.pcapng` format, convert it first via **File → Save As → Wireshark/tcpdump - pcap**.

> [!WARNING]
> **Operational & cryptographic boundaries:** Encrypted **TLS payloads are not decrypted** (record-level detection only). Treat heuristic alerts as triage signals — always corroborate detections against **firewall, IDS, and endpoint logs** before blocking or isolating hosts.

<img src="assets/packetscope-divider.svg" alt="" width="100%" />

<div align="center">
  <sub>Built for defensive network forensics, offline packet triage, and reproducible SOC analysis.</sub>
</div>
