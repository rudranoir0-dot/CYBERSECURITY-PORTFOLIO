# Phishing Email Analyzer (PhishTriage)

A defensive SOC triage workbench for inspecting `.eml` files and raw RFC-5322 email sources, evaluating authentication and spoofing signals, extracting defanged IOCs, and generating ticket-ready triage reports.

## Architecture

```mermaid
flowchart LR
    A[.eml Upload, Raw Paste, or Sample] --> B[Safe RFC-5322 Parser]
    B --> C[Header, Auth, Hop, Link & Attachment Extraction]
    C --> D[Rule-Based Detection & Risk Scoring Engine]
    D --> E[MITRE ATT&CK Mapped Findings & Defanged IOCs]
    E --> F[FastAPI REST API & Dark SOC Web UI]
    E --> G[CLI Markdown & JSON Report Generator]
```

## Features

- **Email Authentication Inspection**: Parses `Authentication-Results`, `ARC-Authentication-Results`, and `Received-SPF` headers for SPF, DKIM, and DMARC verdicts.
- **Identity & Spoofing Detection**: Flags `From` vs `Return-Path` and `From` vs `Reply-To` mismatches, display-name brand/email spoofing, punycode (`xn--`) IDN domains, and homoglyph/typosquatted lookalike domains (including an optional custom **Protected Org Domain** check).
- **Deceptive Link & URL Forensics**: Detects HTML anchor-text vs destination mismatches, raw-IP URLs, `@` userinfo obfuscation, URL shorteners, high-abuse TLDs, and insecure `http://` credential lures.
- **Attachment & Social Engineering Triage**: Computes SHA-256 hashes for all attachments, flags double-extension masquerading (e.g., `.pdf.html`), high-risk executable/script/macro/HTML-smuggling types, urgency/BEC language, and embedded HTML `<form>` / password inputs.
- **Automatic IOC Defanging**: Outputs safe, copy-ready defanged URLs (`hxxps://...`), domains (`evil[.]com`), public IPs, and email addresses for SIEM queries and incident tickets.
- **Mail Routing Path**: Reconstructs chronological `Received` hops from originating server to final mailbox while filtering private RFC-1918 LAN IPs out of external IOC lists.
- **FastAPI Backend + Zero-Build Dark SOC UI**: Includes REST endpoints, strict security headers (CSP, `X-Frame-Options: DENY`, `nosniff`), drag-and-drop `.eml` upload, raw header/body paste, 4 built-in lab scenarios, and one-click Markdown/JSON export. Never renders untrusted email HTML directly.

## Quick start

Requires Python 3.10 or later.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
uvicorn app:app --reload
```

Open `http://127.0.0.1:8000` in your browser. Interactive OpenAPI docs are available at `http://127.0.0.1:8000/docs`.

## CLI usage

Analyze any `.eml` file directly from the terminal and generate Markdown / JSON triage reports:

```powershell
python analyze_email.py samples/02_credential_harvest.eml --md-out reports/sample_triage_report.md
```

Check for lookalike domains targeting your own organization:

```powershell
python analyze_email.py samples/03_bec_invoice_fraud.eml --org-domain acme-corp.com --json-out reports/bec_triage.json
```

## Built-in sample scenarios

All samples in `samples/` use RFC-5737 documentation IP blocks (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and synthetic domains/payloads:

| Sample | Scenario | Expected Risk |
|---|---|---|
| `01_legit_newsletter.eml` | GitHub dependency summary with passing SPF/DKIM/DMARC | Low |
| `02_credential_harvest.eml` | Spoofed M365 alert, auth fails, deceptive IP link, HTML form | Critical |
| `03_bec_invoice_fraud.eml` | Homoglyph domain (`paypa1`), Reply-To hijack, `@` URL trick | Critical |
| `04_malicious_attachment.eml` | Double-extension `.pdf.html` attachment, punycode, shortener | Critical |

## Running tests

```powershell
python -m pytest -v
```

## Scope and limitations

This tool performs static, offline RFC-5322 header and content heuristics for learning and initial SOC triage. It does not perform live DNS/WHOIS queries, URL detonation, or antivirus/sandbox execution of attachments. Risk scores are heuristic indicators, not definitive proof of compromise — always corroborate findings with mail-gateway telemetry, proxy logs, and threat-intelligence feeds before taking containment action.
