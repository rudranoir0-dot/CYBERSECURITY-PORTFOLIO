

# Authentication Brute-Force Detection

A small defensive security-analytics portfolio project for inspecting authentication logs, identifying brute-force and password-spraying patterns, and producing a triage-ready report.

## Architecture

```mermaid
flowchart LR
    A[CSV upload or sample] --> B[Header mapping and validation]
    B --> C[UTC-normalized event records]
    C --> D[Detection engine]
    D --> E[Evidence-linked alerts]
    C --> F[Streamlit investigations and timeline]
    E --> F
    C --> G[Markdown and PDF reports]
    E --> G
```

## Features

- Validates the input CSV and normalizes timestamps to UTC.
- Detects repeated failures from one source IP within a configurable sliding window.
- Detects password spraying across distinct accounts within the same window.
- Detects one account being attacked from multiple source IPs.
- Flags successful sign-ins that follow repeated failures from the same IP/account.
- Supports an IP allowlist to suppress detections from trusted sources.
- Maps differently named CSV columns in the dashboard and previews normalized events.
- Reads comma-, semicolon-, tab-, or pipe-delimited CSV exports.
- Provides a downloadable sample CSV.
- Previews raw rows immediately and browses the complete normalized dataset in pages.
- Preserves source rows as alert evidence and explains why each alert fired.
- Provides overview, threat detection, IP/account investigations, and an event timeline.
- Exports Markdown and PDF incident reports.

## Quick start

Requires Python 3.10 or later.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
streamlit run app.py
```

The dashboard opens with `logs/auth_logs.csv`. Upload another CSV from the sidebar; the main page shows its detected headers and first 100 raw rows before mapping. After mapping, the complete parsed dataset can be browsed in pages. The uploader accepts files up to 250 MB, but parsing and detection use memory, so very large files need sufficient available RAM. A sample CSV is available to download from the sidebar.

## Input format

The analyzer needs four kinds of information: event timestamp, source IP, username/account, and authentication result. Dashboard uploads can map alternate header names (for example `Client IP` to source IP). UTF-8 and BOM-marked UTF-16 files with comma, semicolon, tab, or pipe delimiters are supported. Status values such as `failed`/`denied` and `success`/`allowed` are normalized. Timestamps use ISO-8601; naive timestamps are treated as UTC, and offset-aware timestamps are converted to UTC. If the file does not contain an equivalent field, the related analysis cannot be performed. Invalid rows are reported rather than silently ignored.

## Detection and report

The repeated-failure rule raises a high-severity alert when the configured attempt count is reached for a source IP. Password spraying is based on distinct accounts from one IP; distributed brute force is based on repeated attempts against one account from multiple IPs. Successful sign-ins are correlated with recent failures for the same IP/account. The window boundary is inclusive. Allowlisted IPs are excluded from detections but remain in event metrics and reports.

Generate a report without starting the dashboard:

```powershell
python generate_report.py
```

By default, this writes `reports/security_analysis.md` and `reports/security_incident_report.pdf`. Options include `--input`, `--output`, `--pdf-output`, `--threshold`, `--window-minutes`, `--spray-threshold`, `--distributed-ip-threshold`, and comma-separated `--allowlist`. Reports include active settings, source activity, data-quality warnings, findings, supporting records, and triage recommendations.

Run the tests with:

```powershell
python -m pytest -q
```

## Scope and limitations

This tool supports investigation and learning; its alerts are not proof of malicious activity. Source-IP aggregation can combine legitimate users behind NAT, and distributed attempts across multiple IPs may not meet the per-source rules. Confirm findings with identity-provider and network telemetry before taking action. The included log data is a small illustrative sample, not a production dataset.