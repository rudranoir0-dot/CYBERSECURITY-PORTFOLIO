"""Markdown and JSON SOC triage report generator."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from src.analyzer import defang_email


def render_markdown_report(analysis: dict[str, Any]) -> str:
    """Render an incident-ticket-ready Markdown triage report from an analysis dict."""
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    file_info = analysis["file"]
    headers = analysis["headers"]
    auth = analysis["authentication"]
    verdict = analysis["verdict"]
    findings = analysis["findings"]
    hops = analysis["hops"]
    attachments = analysis["attachments"]
    iocs = analysis["iocs"]

    lines: list[str] = [
        "# Phishing Email Triage Report",
        "",
        f"- **Generated:** {generated_at}",
        f"- **Source File:** `{file_info['filename']}` ({file_info['size_bytes']:,} bytes)",
        f"- **Email SHA-256:** `{file_info['sha256']}`",
        f"- **Risk Score:** **{analysis['risk_score']} / 100**",
        f"- **Verdict:** **{verdict['label']}**",
        f"- **Recommended Action:** {verdict['action']}",
    ]
    if analysis["mitre_techniques"]:
        lines.append(
            f"- **MITRE ATT&CK Techniques:** {', '.join(f'`{t}`' for t in analysis['mitre_techniques'])}"
        )
    if file_info.get("org_domain_checked"):
        lines.append(f"- **Protected Org Domain Checked:** `{file_info['org_domain_checked']}`")

    lines.extend(
        [
            "",
            "## 1. Email Metadata & Authentication",
            "",
            "| Field | Value |",
            "|---|---|",
            f"| **Subject** | `{headers['subject'] or '(empty)'}` |",
            f"| **Date** | `{headers['date'] or '(missing)'}` |",
            f"| **From** | `{headers['from']['display_name']}` `<{defang_email(headers['from']['address']) or '(missing)'}>` |",
            f"| **Reply-To** | `{defang_email(headers['reply_to']['address']) or '(none)'}` |",
            f"| **Return-Path** | `{defang_email(headers['return_path']['address']) or '(none)'}` |",
            f"| **Message-ID** | `{headers['message_id'] or '(missing)'}` |",
            f"| **SPF** | `{auth['spf']['status'].upper()}` |",
            f"| **DKIM** | `{auth['dkim']['status'].upper()}` |",
            f"| **DMARC** | `{auth['dmarc']['status'].upper()}` |",
            "",
        ]
    )

    if analysis.get("warnings"):
        lines.append("> **Parser Warnings:** " + " | ".join(analysis["warnings"]))
        lines.append("")

    lines.extend(["## 2. Detection Findings", ""])
    if not findings:
        lines.append("No phishing indicators fired for this email.")
        lines.append("")
    else:
        lines.extend(
            [
                "| Severity | Rule | MITRE | Impact | Finding |",
                "|---|---|---|---:|---|",
            ]
        )
        for f in findings:
            lines.append(
                f"| **{f['severity'].upper()}** | `{f['rule_id']}` | `{f['mitre_attack']}` | +{f['score_impact']} | {f['title']} |"
            )
        lines.append("")
        for f in findings:
            lines.append(f"### [{f['severity'].upper()}] {f['rule_id']} — {f['title']}")
            lines.append("")
            lines.append(f"{f['summary']}")
            lines.append("")
            if f["evidence"]:
                lines.append("**Evidence:**")
                for ev in f["evidence"]:
                    lines.append(f"- `{ev}`")
                lines.append("")

    lines.extend(["## 3. Routing Path (Received Hops)", ""])
    if not hops:
        lines.append("No `Received` headers present in this email.")
        lines.append("")
    else:
        lines.extend(
            [
                "| Hop | From | By | Protocol | IPs | Timestamp |",
                "|---:|---|---|---|---|---|",
            ]
        )
        for hop in hops:
            ip_str = ", ".join(hop["ips"]) if hop["ips"] else "—"
            lines.append(
                f"| {hop['hop']} | `{hop['from_host'] or '—'}` | `{hop['by_host'] or '—'}` | `{hop['protocol'] or '—'}` | `{ip_str}` | {hop['timestamp'] or '—'} |"
            )
        lines.append("")

    lines.extend(["## 4. Attachments", ""])
    if not attachments:
        lines.append("No attachments found.")
        lines.append("")
    else:
        lines.extend(
            [
                "| Filename | Content-Type | Size (bytes) | SHA-256 |",
                "|---|---|---:|---|",
            ]
        )
        for att in attachments:
            lines.append(
                f"| `{att['filename']}` | `{att['content_type']}` | {att['size_bytes']:,} | `{att['sha256']}` |"
            )
        lines.append("")

    lines.extend(["## 5. Defanged Indicators of Compromise (IOCs)", ""])
    lines.append("All network IOCs below are defanged for safe ticket sharing:")
    lines.append("")

    def _ioc_section(label: str, items: list[str]) -> None:
        lines.append(f"### {label}")
        if not items:
            lines.append("- None extracted")
        else:
            for item in items:
                lines.append(f"- `{item}`")
        lines.append("")

    _ioc_section("URLs", iocs["urls"])
    _ioc_section("Domains", iocs["domains"])
    _ioc_section("Public IPs", iocs["public_ips"])
    _ioc_section("Email Addresses", iocs["emails"])

    lines.extend(["## 6. Recommended SOC Triage Actions", ""])
    for idx, rec in enumerate(analysis["recommendations"], start=1):
        lines.append(f"{idx}. {rec}")

    lines.extend(
        [
            "",
            "---",
            "*Scope & limitations: This triage report uses static, heuristic header/content rules without live DNS, sandbox detonation, or threat-intel lookups. Always corroborate findings against mail-gateway telemetry before taking containment action.*",
            "",
        ]
    )
    return "\n".join(lines)


def write_reports(
    analysis: dict[str, Any],
    markdown_path: str | Path | None = None,
    json_path: str | Path | None = None,
) -> dict[str, Path]:
    """Write Markdown and/or JSON triage reports to disk."""
    written: dict[str, Path] = {}
    if markdown_path:
        md_file = Path(markdown_path)
        md_file.parent.mkdir(parents=True, exist_ok=True)
        md_file.write_text(render_markdown_report(analysis), encoding="utf-8")
        written["markdown"] = md_file
    if json_path:
        js_file = Path(json_path)
        js_file.parent.mkdir(parents=True, exist_ok=True)
        js_file.write_text(json.dumps(analysis, indent=2), encoding="utf-8")
        written["json"] = js_file
    return written
