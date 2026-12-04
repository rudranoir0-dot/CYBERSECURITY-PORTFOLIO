from collections import Counter
from datetime import datetime, timezone


def _markdown_cell(value):
    return str(value).replace("|", r"\|").replace("\r", " ").replace("\n", " ")


def get_data_quality_warnings(events):
    """Report basic duplicate, ordering, and empty-input issues for the supplied events."""
    if not events:
        return ["No authentication events were loaded."]

    warnings = []
    seen_events = set()
    duplicate_count = 0
    out_of_order_count = 0
    previous_timestamp = None
    for event in events:
        event_key = (
            event["timestamp"],
            event["ip_address"],
            event["username"],
            event["status"],
        )
        if event_key in seen_events:
            duplicate_count += 1
        else:
            seen_events.add(event_key)
        if (
            previous_timestamp is not None
            and event["timestamp"] < previous_timestamp
        ):
            out_of_order_count += 1
        previous_timestamp = event["timestamp"]

    if duplicate_count:
        warnings.append(f"Found {duplicate_count} duplicate authentication event row(s).")

    if out_of_order_count:
        warnings.append(
            f"Found {out_of_order_count} row(s) that are out of timestamp order; "
            "detection sorts events by time."
        )

    return warnings


def generate_security_report(
    events,
    alerts,
    threshold=5,
    window_minutes=5,
    generated_at=None,
    spray_threshold=3,
    distributed_ip_threshold=3,
    allowlist=None,
):
    """Create a concise Markdown report from parsed events and detector alerts."""
    generated_at = generated_at or datetime.now(timezone.utc)
    if generated_at.tzinfo is None:
        generated_at = generated_at.replace(tzinfo=timezone.utc)

    failed_events = [event for event in events if event["status"] == "failed"]
    successful_events = [event for event in events if event["status"] == "success"]
    source_count = len({event["ip_address"] for event in events})
    account_count = len({event["username"] for event in events})
    first_event = min((event["timestamp"] for event in events), default=None)
    last_event = max((event["timestamp"] for event in events), default=None)
    data_warnings = get_data_quality_warnings(events)
    failures_by_source = Counter(
        event["ip_address"] for event in failed_events
    )
    successful_by_source = Counter(
        event["ip_address"] for event in successful_events
    )
    all_sources = set(failures_by_source) | set(successful_by_source)
    top_sources = sorted(
        all_sources,
        key=lambda source_ip: (
            failures_by_source[source_ip] + successful_by_source[source_ip],
            failures_by_source[source_ip],
        ),
        reverse=True,
    )[:10]
    maximum_failures = max(failures_by_source.values(), default=0)
    allowlisted_sources = sorted({
        str(ip_address).strip()
        for ip_address in (allowlist or [])
        if str(ip_address).strip()
    })

    lines = [
        "# Authentication Security Analysis",
        "",
        f"Generated: {generated_at.astimezone(timezone.utc).isoformat()}",
        "",
        "## Executive summary",
        "",
        (
            f"Analyzed **{len(events)}** authentication events from **{source_count}** "
            f"source IP(s) across **{account_count}** account(s). The dataset contains "
            f"**{len(failed_events)}** failed and **{len(successful_events)}** successful "
            f"attempt(s). **{len(alerts)}** detection alert(s) were raised."
        ),
        "",
        "## Analysis scope",
        "",
        f"- Detection threshold: {threshold} failed attempts",
        f"- Sliding time window: {window_minutes} minutes (inclusive boundary)",
        f"- Password spraying threshold: {spray_threshold} distinct accounts",
        f"- Distributed brute-force threshold: {threshold} failures across at least {distributed_ip_threshold} sources",
        f"- Allowlisted source IPs excluded from detections: {', '.join(allowlisted_sources) if allowlisted_sources else 'none'}",
        "- Detection types: repeated failures, password spraying, distributed brute force, and successful login after repeated failures",
        (
            f"- Event time range: {first_event.isoformat()} to {last_event.isoformat()}"
            if first_event and last_event
            else "- Event time range: no events"
        ),
        "",
        "## Event volume by source",
        "",
    ]

    if top_sources:
        lines.extend([
            "| Source IP | Failed | Successful | Failed attempts |",
            "|---|---:|---:|---|",
        ])
        for source_ip in top_sources:
            failed_count = failures_by_source[source_ip]
            bar_length = (
                round(failed_count / maximum_failures * 20)
                if maximum_failures
                else 0
            )
            lines.append(
                f"| {_markdown_cell(source_ip)} | {failed_count} "
                f"| {successful_by_source[source_ip]} "
                f"| `{'#' * bar_length}` |"
            )
    else:
        lines.append("No source activity to chart.")

    lines.extend([
        "",
        "## Data quality",
        "",
    ])
    if data_warnings:
        lines.extend(f"- Warning: {_markdown_cell(warning)}" for warning in data_warnings)
    else:
        lines.append("No duplicate rows or out-of-order timestamps were detected.")

    lines.extend([
        "",
        "## Findings",
        "",
    ])

    if alerts:
        lines.extend([
            "| Severity | Detection | Source IP(s) | Failed attempts | Accounts | Why flagged | Time range |",
            "|---|---|---|---:|---|---|---|",
        ])
        for alert in alerts:
            accounts = ", ".join(alert["usernames"])
            source_ips = ", ".join(alert.get("source_ips", [alert["ip_address"]]))
            time_range = f'{alert["first_seen"]} to {alert["last_seen"]}'
            lines.append(
                f'| {_markdown_cell(alert["severity"])} '
                f'| {_markdown_cell(alert["type"])} '
                f'| {_markdown_cell(source_ips)} '
                f'| {alert["failed_attempts"]} '
                f'| {_markdown_cell(accounts)} '
                f'| {_markdown_cell(alert["reason"])} '
                f'| {_markdown_cell(time_range)} |'
            )
    else:
        lines.append("No events met the configured alert criteria.")

    lines.extend(["", "## Supporting evidence", ""])
    if alerts:
        for alert_number, alert in enumerate(alerts, start=1):
            lines.extend([
                f'### Alert {alert_number}: {_markdown_cell(alert["type"])}',
                "",
                "| Event ID | Timestamp (UTC) | Source IP | Account | Result | Original record |",
                "|---:|---|---|---|---|---|",
            ])
            for record in alert["evidence"][:100]:
                raw_record = record["raw_record"] or {
                    "timestamp": record["timestamp"],
                    "ip_address": record["ip_address"],
                    "username": record["username"],
                    "status": record["status"],
                }
                lines.append(
                    f'| {record["event_id"] or ""} '
                    f'| {_markdown_cell(record["timestamp"])} '
                    f'| {_markdown_cell(record["ip_address"])} '
                    f'| {_markdown_cell(record["username"])} '
                    f'| {_markdown_cell(record["status"])} '
                    f'| {_markdown_cell(raw_record)} |'
                )
            lines.append("")
            if len(alert["evidence"]) > 100:
                lines.append(
                    f'*Showing the first 100 of {len(alert["evidence"])} supporting records; '
                    "the full event set remains available in the dashboard and original CSV.*"
                )
                lines.append("")
    else:
        lines.append("No alert evidence records were generated.")

    lines.extend([
        "",
        "## Recommended actions",
        "",
        "- Confirm whether the flagged source IPs and targeted accounts are expected.",
        "- Review identity-provider and network telemetry around each finding's time range.",
        "- Apply rate limiting, MFA, and account lockout controls according to organizational policy.",
        "- Investigate successful sign-ins correlated with recent failures, including MFA and session context.",
        "- Review distributed-source findings across network and identity telemetry before blocking individual IPs.",
        "- Keep the allowlist narrow, documented, and reviewed to avoid suppressing real activity.",
        "",
        "## Limitations",
        "",
        "- Findings are indicators for triage, not proof of malicious activity.",
        "- Results depend on the supplied CSV being complete, correctly timestamped, and consistently normalized.",
        "- IP aggregation may combine unrelated users behind NAT or miss activity spread across multiple sources.",
        "",
    ])
    return "\n".join(lines)
