# Cybersecurity Portfolio

A collection of hands-on defensive security engineering and SOC analytics projects focused on log analysis, phishing triage, detection engineering, and automated incident reporting.

## Projects

| # | Project | Focus Area | Tech Stack | Highlights |
|---|---|---|---|---|
| 01 | [Authentication Brute-Force Detection](01-Brute-Force-Detection/) | Identity & Auth Log Analytics | Python, Streamlit, Pandas, Plotly, ReportLab, Pytest | Sliding-window brute-force, password-spraying, distributed attack & post-failure compromise detection with Markdown/PDF incident reports. |
| 02 | [Phishing Email Analyzer (PhishTriage)](02-Phishing-Email-Analyzer/) | Email Forensics & SOC Triage | Python, FastAPI, Uvicorn, HTML/CSS/JS, Pytest | Offline `.eml` parser, SPF/DKIM/DMARC & lookalike-domain checks, deceptive link & double-extension detection, MITRE ATT&CK tags, defanged IOCs, REST API & dark SOC web UI. |

## Repository principles

- **Evidence-first detections**: Every alert links back to the exact raw rows, headers, URLs, or file hashes that triggered it.
- **Safe & reproducible lab data**: All included logs and `.eml` samples are synthetic and use non-production/RFC-5737 test ranges.
- **Automated testing**: Each project ships with `pytest` unit and/or integration tests to keep detection rules verifiable.
- **Clear scope & limitations**: Each project explicitly documents heuristic trade-offs and recommended analyst verification steps.

## Running a project

Each project is self-contained in its own directory with its own `requirements.txt`, sample data, tests, and `README.md`. Navigate into a project folder, create a Python virtual environment, install dependencies, and follow its quick-start instructions.
