# 🛡️ Defensive Security & SOC Engineering Portfolio

A curated collection of hands-on defensive security, threat detection, and SOC automation projects. Each tool is engineered around **evidence-first triage**, **reproducible lab data**, and **automated verification** to mirror real-world Security Operations Center (SOC) workflows.

---

## 📂 Featured Projects

| # | Project | Domain | Stack | Core Capabilities |
|---|---|---|---|---|
| **01** | **[Authentication Brute-Force Detection](01-Brute-Force-Detection/)** | Identity & Auth Log Analytics | `Python` `Streamlit` `Pandas` `Plotly` `ReportLab` `Pytest` | Sliding-window brute-force, password-spraying, distributed attack, and post-failure compromise detection with automated Markdown/PDF incident reports. |
| **02** | **[PhishTriage — Phishing Email Analyzer](02-Phishing-Email-Analyzer/)** | Email Forensics & SOC Triage | `Python` `FastAPI` `Uvicorn` `HTML/CSS/JS` `Pytest` | Offline `.eml` parser with SPF/DKIM/DMARC validation, lookalike-domain & double-extension checks, MITRE ATT&CK mapping, IOC defanging, REST API, and dark SOC web UI. |

---

## 🎯 Engineering & Detection Principles

* **Evidence-First Detections:** Alerts never operate as black boxes—every finding links directly back to the exact raw log rows, email headers, URLs, or file hashes that triggered the rule.
* **Safe & Reproducible Lab Data:** All bundled log datasets and `.eml` samples are synthetically generated using non-production and RFC-5737 documentation IP ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) for safe local execution.
* **Test-Driven Detection Logic:** Every project ships with a `pytest` suite covering edge cases, false-positive boundaries, and parser integrity so detection rules remain verifiable as they evolve.
* **Transparent Scope & Trade-offs:** Each project explicitly documents heuristic limitations, evasion considerations, and recommended Tier-1/Tier-2 analyst verification steps.

---

## 🗂️ Repository Structure

```text
CYBERSECURITY-PORTFOLIO/
├── 01-Brute-Force-Detection/       # Auth log ingestion, anomaly windows & PDF/MD reporting
│   ├── app.py
│   ├── sample_data/
│   ├── tests/
│   ├── requirements.txt
│   └── README.md
├── 02-Phishing-Email-Analyzer/     # Offline .eml triage engine, FastAPI backend & SOC dashboard
│   ├── app/
│   ├── sample_emails/
│   ├── tests/
│   ├── requirements.txt
│   └── README.md
└── README.md
