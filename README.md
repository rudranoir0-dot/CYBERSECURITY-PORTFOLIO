# 🛡️ Defensive Security & SOC Engineering Portfolio

A curated collection of hands-on defensive security, threat detection, and SOC automation projects. Each tool is engineered around **evidence-first triage**, **reproducible lab data**, and **automated verification** to mirror real-world Security Operations Center (SOC) workflows.

---

## 📂 Featured Projects

| # | Project | Domain | Stack | Core Capabilities |
|---|---|---|---|---|
| **01** | **[Authentication Brute-Force Detection](01-Brute-Force-Detection/)** | Identity & Auth Log Analytics | `Python` `Streamlit` `Pandas` `Plotly` `ReportLab` `Pytest` | Sliding-window brute-force, password-spraying, distributed attack, and post-failure compromise detection with automated Markdown/PDF incident reports. |
| **02** | **[PhishTriage — Phishing Email Analyzer](02-Phishing-Email-Analyzer/)** | Email Forensics & SOC Triage | `Python` `FastAPI` `Uvicorn` `HTML/CSS/JS` `Pytest` | Offline `.eml` parser with SPF/DKIM/DMARC validation, lookalike-domain & double-extension checks, MITRE ATT&CK mapping, IOC defanging, REST API, and dark SOC web UI. |
| **03** | **[PacketScope — Network Packet & PCAP Analyzer](03-Packet-Analyzer/)** | Network Forensics & Traffic Analysis | `Python` `FastAPI` `Uvicorn` `HTML/CSS/JS` `Pytest` | Pure-Python libpcap (`.pcap`) L2–L7 decoder (no Npcap required) with TCP port-scan, SYN-burst, DNS-tunneling, and cleartext HTTP detection, interactive hex inspector, and Markdown/JSON reports. |
| **04** | **[VT-Triage — VirusTotal Malware & IOC Detector](04-VirusTotal-Malware-Detector/)** | Threat Intelligence & Malware Triage | `Python` `FastAPI` `HTTPX` `HTML/CSS/JS` `Pytest` | Privacy-first local SHA-256 file hashing + VirusTotal v3 API lookup for hashes, URLs, domains, and IPs with offline demo mode, TTL rate-limit cache, vendor breakdown, and triage reports. |

---

## 🎯 Engineering & Detection Principles

* **Evidence-First Detections:** Alerts never operate as black boxes—every finding links directly back to the exact raw log rows, email headers, network packets, URLs, or file hashes that triggered the rule.
* **Safe & Reproducible Lab Data:** All bundled log datasets, `.eml` samples, `.pcap` captures, and demo threat-intel fixtures are synthetically generated using non-production and RFC-5737 documentation IP ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) or standard harmless test signatures (EICAR hash) for safe local execution.
* **Test-Driven Detection Logic:** Every project ships with a `pytest` suite covering edge cases, false-positive boundaries, and parser integrity so detection rules remain verifiable as they evolve.
* **Transparent Scope & Trade-offs:** Each project explicitly documents heuristic limitations, evasion considerations, and recommended Tier-1/Tier-2 analyst verification steps.

---

## 🗂️ Repository Structure

```text
CYBERSECURITY-PORTFOLIO/
├── 01-Brute-Force-Detection/       # Auth log ingestion, anomaly windows & PDF/MD reporting
│   ├── app.py
│   ├── logs/
│   ├── src/
│   ├── requirements.txt
│   └── README.md
├── 02-Phishing-Email-Analyzer/     # Offline .eml triage engine, FastAPI backend & SOC dashboard
│   ├── app.py
│   ├── samples/
│   ├── src/
│   ├── tests/
│   ├── requirements.txt
│   └── README.md
├── 03-Packet-Analyzer/             # Pure-Python libpcap decoder, anomaly detector & hex workbench
│   ├── app.py
│   ├── samples/
│   ├── src/
│   ├── tests/
│   ├── requirements.txt
│   └── README.md
├── 04-VirusTotal-Malware-Detector/ # VirusTotal v3 API file/IOC scanner, demo mode & triage UI
│   ├── app.py
│   ├── src/
│   ├── tests/
│   ├── requirements.txt
│   └── README.md
└── README.md
```
