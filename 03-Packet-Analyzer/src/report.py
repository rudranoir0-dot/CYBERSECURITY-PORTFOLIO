"""Markdown and JSON forensic report generator for PCAP analyses."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def render_markdown_report(analysis: dict[str, Any]) -> str:
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    finfo = analysis["file"]
    summary = analysis["summary"]
    verdict = analysis["verdict"]
    findings = analysis["findings"]

    lines: list[str] = [
        "# Network Packet Forensics Report",
        "",
        f"- **Generated:** {generated_at}",
        f"- **Capture File:** `{finfo['filename']}` ({finfo['size_bytes']:,} bytes)",
        f"- **SHA-256:** `{finfo['sha256']}`",
        f"- **Packets Analyzed:** {summary['total_packets']:,} ({summary['total_bytes']:,} bytes over {finfo['duration_seconds']}s)",
        f"- **Risk Score:** **{analysis['risk_score']} / 100**",
        f"- **Verdict:** **{verdict['label']}**",
        f"- **Recommended Action:** {verdict['action']}",
    ]
    if analysis["mitre_techniques"]:
        lines.append(
            f"- **MITRE ATT&CK:** {', '.join(f'`{t}`' for t in analysis['mitre_techniques'])}"
        )

    lines.extend(["", "## 1. Protocol Distribution", "", "| Protocol | Packets |", "|---|---:|"])
    for proto, count in summary["protocol_distribution"].items():
        lines.append(f"| `{proto}` | {count:,} |")

    lines.extend(["", "## 2. Security Findings", ""])
    if not findings:
        lines.append("No anomalous traffic signatures fired in this capture.")
    else:
        lines.extend(["| Severity | Rule | MITRE | Impact | Finding |", "|---|---|---|---:|---|"])
        for f in findings:
            lines.append(
                f"| **{f['severity'].upper()}** | `{f['rule_id']}` | `{f['mitre_attack']}` | +{f['score_impact']} | {f['title']} |"
            )
        lines.append("")
        for f in findings:
            lines.append(f"### [{f['severity'].upper()}] {f['rule_id']} — {f['title']}")
            lines.append("")
            lines.append(f["summary"])
            lines.append("")
            if f["evidence"]:
                lines.append("**Evidence:**")
                for ev in f["evidence"]:
                    lines.append(f"- `{ev}`")
                lines.append("")

    lines.extend(
        [
            "## 3. Top Conversations",
            "",
            "| Source IP | Destination IP | Protocol | Packets | Bytes |",
            "|---|---|---|---:|---:|",
        ]
    )
    for conv in summary["conversations"]:
        lines.append(
            f"| `{conv['src_ip']}` | `{conv['dst_ip']}` | `{conv['protocol']}` | {conv['packets']:,} | {conv['bytes']:,} |"
        )

    lines.extend(["", "## 4. Recommended SOC Actions", ""])
    for idx, rec in enumerate(analysis["recommendations"], start=1):
        lines.append(f"{idx}. {rec}")

    lines.extend(
        [
            "",
            "---",
            "*Scope & limitations: Static heuristic inspection of unencrypted headers and payloads in libpcap files. Encrypted TLS payloads are not decrypted; correlate alerts with firewall, IDS, and endpoint telemetry.*",
            "",
        ]
    )
    return "\n".join(lines)


def write_reports(
    analysis: dict[str, Any],
    markdown_path: str | Path | None = None,
    json_path: str | Path | None = None,
) -> dict[str, Path]:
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
