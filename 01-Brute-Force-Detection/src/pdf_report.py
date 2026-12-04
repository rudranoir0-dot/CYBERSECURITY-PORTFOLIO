from collections import Counter
from datetime import datetime, timezone
from io import BytesIO
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import (
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from src.report import get_data_quality_warnings


def _paragraph(value, style):
    safe_text = escape(str(value)).replace("&lt;br/&gt;", "<br/>")
    return Paragraph(safe_text.replace("\n", "<br/>"), style)


def _styled_table(rows, widths, header=True):
    table = Table(rows, colWidths=widths, repeatRows=1 if header else 0)
    commands = [
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]
    if header:
        commands.extend([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1F3A5F")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ])
    table.setStyle(TableStyle(commands))
    return table


def generate_pdf_report(
    events,
    alerts,
    threshold=5,
    window_minutes=5,
    spray_threshold=3,
    distributed_ip_threshold=3,
    allowlist=None,
):
    """Render the analysis and its supporting event records as a downloadable PDF."""
    buffer = BytesIO()
    document = SimpleDocTemplate(
        buffer,
        pagesize=letter,
        rightMargin=0.55 * inch,
        leftMargin=0.55 * inch,
        topMargin=0.55 * inch,
        bottomMargin=0.55 * inch,
        title="Authentication Security Incident Report",
        author="Authentication Threat Monitor",
    )
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(
        name="ReportTitle",
        parent=styles["Title"],
        alignment=TA_CENTER,
        textColor=colors.HexColor("#1F3A5F"),
        spaceAfter=12,
    ))
    styles.add(ParagraphStyle(
        name="SmallBody",
        parent=styles["BodyText"],
        fontSize=8,
        leading=10,
    ))

    failed_events = [event for event in events if event["status"] == "failed"]
    successful_events = [event for event in events if event["status"] == "success"]
    source_count = len({event["ip_address"] for event in events})
    account_count = len({event["username"] for event in events})
    failures_by_source = Counter(event["ip_address"] for event in failed_events)
    successes_by_source = Counter(event["ip_address"] for event in successful_events)
    source_ips = sorted(
        set(failures_by_source) | set(successes_by_source),
        key=lambda ip: (
            failures_by_source[ip] + successes_by_source[ip],
            failures_by_source[ip],
        ),
        reverse=True,
    )[:15]
    allowlisted_sources = sorted({
        str(ip_address).strip()
        for ip_address in (allowlist or [])
        if str(ip_address).strip()
    })
    generated_at = datetime.now(timezone.utc).isoformat()

    story = [
        Paragraph("Authentication Security Incident Report", styles["ReportTitle"]),
        Paragraph(f"Generated: {escape(generated_at)}", styles["BodyText"]),
        Spacer(1, 8),
        Paragraph("Executive summary", styles["Heading2"]),
        Paragraph(
            f"Analyzed {len(events)} authentication events from {source_count} source IP(s) "
            f"across {account_count} account(s): {len(failed_events)} failed, "
            f"{len(successful_events)} successful, and {len(alerts)} alert(s).",
            styles["BodyText"],
        ),
        Spacer(1, 8),
        Paragraph("Detection settings", styles["Heading2"]),
        _styled_table([
            ["Setting", "Value"],
            ["Sliding window", f"{window_minutes} minutes"],
            ["Brute-force threshold", f"{threshold} failures"],
            ["Password-spraying threshold", f"{spray_threshold} distinct accounts"],
            ["Distributed-attempt threshold", f"{threshold} failures across {distributed_ip_threshold} sources"],
            ["Allowlisted IPs", ", ".join(allowlisted_sources) or "None"],
        ], [2.4 * inch, 4.8 * inch]),
        Spacer(1, 8),
        Paragraph("Source activity", styles["Heading2"]),
    ]

    if source_ips:
        source_rows = [["Source IP", "Failed", "Successful"]]
        source_rows.extend([
            [ip, str(failures_by_source[ip]), str(successes_by_source[ip])]
            for ip in source_ips
        ])
        story.append(_styled_table(source_rows, [3.6 * inch, 1.8 * inch, 1.8 * inch]))
    else:
        story.append(Paragraph("No source activity was present.", styles["BodyText"]))

    story.extend([
        Spacer(1, 8),
        Paragraph("Data quality", styles["Heading2"]),
    ])
    quality_warnings = get_data_quality_warnings(events)
    for warning in quality_warnings or ["No duplicate rows or out-of-order timestamps were detected."]:
        story.append(Paragraph(f"- {escape(warning)}", styles["BodyText"]))

    story.extend([
        Spacer(1, 8),
        Paragraph("Findings", styles["Heading2"]),
    ])
    if alerts:
        finding_rows = [[
            "Severity",
            "Detection / source / account",
            "Evidence summary",
        ]]
        for alert in alerts:
            sources = ", ".join(alert.get("source_ips", [alert["ip_address"]]))
            accounts = ", ".join(alert["usernames"])
            finding_rows.append([
                _paragraph(alert["severity"], styles["SmallBody"]),
                _paragraph(
                    f'{alert["type"]}<br/>Source(s): {sources}<br/>Account(s): {accounts}',
                    styles["SmallBody"],
                ),
                _paragraph(
                    f'{alert["reason"]}<br/>'
                    f'{alert["first_seen"]} to {alert["last_seen"]}',
                    styles["SmallBody"],
                ),
            ])
        story.append(_styled_table(
            finding_rows,
            [0.8 * inch, 2.8 * inch, 3.6 * inch],
        ))
    else:
        story.append(Paragraph("No events met the configured alert criteria.", styles["BodyText"]))

    story.extend([
        Spacer(1, 8),
        Paragraph("Supporting evidence", styles["Heading2"]),
    ])
    if alerts:
        for alert_number, alert in enumerate(alerts, start=1):
            story.append(Paragraph(
                f'{alert_number}. {escape(alert["type"])} — {escape(alert["reason"])}',
                styles["BodyText"],
            ))
            evidence_rows = [[
                "Event ID",
                "Timestamp (UTC)",
                "Source IP",
                "Username",
                "Result",
                "Original CSV record",
            ]]
            for record in alert["evidence"][:25]:
                raw_record = record["raw_record"] or {
                    "timestamp": record["timestamp"],
                    "ip_address": record["ip_address"],
                    "username": record["username"],
                    "status": record["status"],
                }
                evidence_rows.append([
                    _paragraph(record["event_id"] or "", styles["SmallBody"]),
                    _paragraph(record["timestamp"], styles["SmallBody"]),
                    _paragraph(record["ip_address"], styles["SmallBody"]),
                    _paragraph(record["username"], styles["SmallBody"]),
                    _paragraph(record["status"], styles["SmallBody"]),
                    _paragraph(raw_record, styles["SmallBody"]),
                ])
            story.append(_styled_table(
                evidence_rows,
                [0.5 * inch, 1.3 * inch, 1.0 * inch, 1.2 * inch, 0.6 * inch, 1.9 * inch],
            ))
            story.append(Spacer(1, 8))
    else:
        story.append(Paragraph("No supporting records were associated with alerts.", styles["BodyText"]))

    story.extend([
        Paragraph("Recommended investigation", styles["Heading2"]),
        Paragraph(
            "Validate affected accounts and source IPs against identity-provider, MFA, "
            "network, and endpoint telemetry. Confirm whether sign-ins succeeded, review "
            "session activity, preserve relevant logs, and apply access-control changes "
            "according to organizational policy. These findings are triage indicators, "
            "not proof of malicious activity.",
            styles["BodyText"],
        ),
    ])

    document.build(story)
    return buffer.getvalue()
