from collections import Counter
from pathlib import Path

import pandas as pd
import plotly.express as px
import streamlit as st

from src.detector import (
    analyze_events,
    get_auth_log_columns,
    parse_auth_logs,
    preview_auth_log_rows,
)
from src.pdf_report import generate_pdf_report
from src.report import generate_security_report, get_data_quality_warnings


PROJECT_DIR = Path(__file__).resolve().parent
FIELD_LABELS = {
    "timestamp": "Timestamp / event time",
    "ip_address": "Source IP address",
    "username": "Username / account",
    "status": "Authentication result",
}
COLUMN_ALIASES = {
    "timestamp": ("timestamp", "event_time", "datetime", "date_time", "time", "timecreated", "date"),
    "ip_address": ("ip_address", "source_ip", "source_ip_address", "src_ip", "client_ip", "remote_addr", "ip", "source_address", "origin"),
    "username": ("username", "user_name", "account", "account_name", "user", "principal", "principal_name", "login", "target_user", "target_user_name"),
    "status": ("status", "result", "outcome", "auth_result", "authentication_result", "event_result", "login_outcome", "action"),
}


def suggest_column(field, columns):
    normalized = {
        column: (
            column.casefold()
            .replace("-", "_")
            .replace(" ", "_")
        )
        for column in columns
    }
    return next(
        (
            column
            for alias in COLUMN_ALIASES[field]
            for column, normalized_name in normalized.items()
            if normalized_name == alias
        ),
        None,
    )


def event_frame(events):
    return pd.DataFrame([
        {
            "Event ID": event["event_id"],
            "Timestamp (UTC)": event["timestamp"],
            "Source IP": event["ip_address"],
            "Username": event["username"],
            "Result": event["status"].title(),
        }
        for event in events
    ])


def original_event_frame(events):
    rows = []
    for event in events:
        original_record = event["raw_record"] or {
            "timestamp": event["timestamp"].isoformat(),
            "ip_address": event["ip_address"],
            "username": event["username"],
            "status": event["status"],
        }
        rows.append({"Event ID": event["event_id"], **original_record})
    return pd.DataFrame(rows)


def render_event_table(events, key):
    if not events:
        st.info("No rows are available.")
        return []

    controls = st.columns([1, 1, 3])
    with controls[0]:
        page_size = st.selectbox(
            "Rows per page",
            [100, 250, 500, 1000],
            index=1,
            key=f"{key}_page_size",
        )
    page_count = max(1, (len(events) + page_size - 1) // page_size)
    with controls[1]:
        page_number = st.number_input(
            "Page",
            min_value=1,
            max_value=page_count,
            value=1,
            step=1,
            key=f"{key}_page_number",
        )
    start = (int(page_number) - 1) * page_size
    page_events = events[start:start + page_size]
    st.caption(
        f"Rows {start + 1:,}–{start + len(page_events):,} of {len(events):,} "
        f"({page_count:,} page(s))."
    )
    st.dataframe(original_event_frame(page_events), width="stretch", hide_index=True)
    return page_events


def source_ips_for_alert(alert):
    if "source_ips" in alert:
        return alert["source_ips"]
    return [alert["ip_address"]]


st.set_page_config(
    page_title="Authentication Threat Monitor",
    page_icon=":shield:",
    layout="wide",
)

st.title("Authentication Threat Monitor")
st.caption(
    "A log-based investigation tool for suspicious authentication activity. "
    "Alerts support triage; they do not prove malicious activity."
)

with st.sidebar:
    st.header("Log source")
    uploaded_file = st.file_uploader(
        "Upload authentication CSV",
        type=["csv"],
        max_upload_size=250,
        help="Supports CSV files up to 250 MB. Large datasets are browsed in pages.",
    )
    sample_path = PROJECT_DIR / "logs" / "auth_logs.csv"
    st.download_button(
        "Download sample CSV",
        data=sample_path.read_bytes(),
        file_name="auth_logs_sample.csv",
        mime="text/csv",
    )
    st.divider()
    st.header("Detection settings")
    threshold = st.number_input("Failures for brute-force threshold", min_value=1, value=5, step=1)
    window_minutes = st.number_input("Sliding window (minutes)", min_value=1, value=5, step=1)
    spray_threshold = st.number_input(
        "Distinct accounts for password spraying",
        min_value=2,
        value=3,
        step=1,
    )
    distributed_ip_threshold = st.number_input(
        "Distinct sources for distributed brute force",
        min_value=2,
        value=3,
        step=1,
    )
    allowlist_text = st.text_input(
        "Allowlisted source IPs",
        help="Comma-separated IPs excluded from detections, but retained in metrics and reports.",
    )

column_mapping = None
if uploaded_file is not None:
    st.subheader("Map your uploaded CSV")
    st.caption(
        f"Selected file: {uploaded_file.name} "
        f"({uploaded_file.size / (1024 * 1024):.1f} MB)"
    )
    if uploaded_file.size >= 50 * 1024 * 1024:
        st.warning(
            "Large file selected. The full file is analyzed, but parsing keeps "
            "normalized events in memory; available RAM affects processing time."
        )
    st.caption(
        "The detected headers and four required mappings are shown here. "
        "Check each selection before analysis."
    )
    try:
        columns = get_auth_log_columns(uploaded_file)
    except (OSError, UnicodeDecodeError, ValueError) as error:
        st.error(f"Could not read the CSV headers: {error}")
        st.stop()

    if not columns:
        st.error("No CSV headers were detected. Check the file and its delimiter.")
        st.stop()

    st.dataframe(
        pd.DataFrame({"Detected CSV column": columns}),
        width="stretch",
        hide_index=True,
    )
    preview_rows = preview_auth_log_rows(uploaded_file, limit=100)
    if preview_rows:
        st.markdown("**CSV data preview — first 100 rows**")
        st.dataframe(
            pd.DataFrame(preview_rows),
            width="stretch",
            hide_index=True,
        )
    else:
        st.info("The CSV has headers but no data rows.")

    options = ["-- Select a column --"] + columns
    column_mapping = {}
    mapping_columns = st.columns(2)
    for index, (field, label) in enumerate(FIELD_LABELS.items()):
        suggested = suggest_column(field, columns)
        default_index = options.index(suggested) if suggested in options else 0
        with mapping_columns[index // 2]:
            column_mapping[field] = st.selectbox(
                label,
                options,
                index=default_index,
                key=f"column_{field}",
            )

    unmapped = [
        label
        for field, label in FIELD_LABELS.items()
        if column_mapping[field] == "-- Select a column --"
    ]
    if unmapped:
        st.warning(
            "Select a detected CSV column for every required field. "
            "The main dashboard will load after all four are mapped."
        )
        st.stop()
    if len(set(column_mapping.values())) != len(FIELD_LABELS):
        st.warning("Each required field must map to a different CSV column.")
        st.stop()

allowlist = [
    ip_address.strip()
    for ip_address in allowlist_text.split(",")
    if ip_address.strip()
]

try:
    with st.spinner("Reading and analyzing every row in the selected log..."):
        events = parse_auth_logs(
            uploaded_file if uploaded_file is not None else sample_path,
            column_mapping=column_mapping,
        )
        alerts = analyze_events(
            events,
            threshold=int(threshold),
            window_minutes=int(window_minutes),
            spray_threshold=int(spray_threshold),
            distributed_ip_threshold=int(distributed_ip_threshold),
            allowlist=allowlist,
        )
except (OSError, UnicodeDecodeError, ValueError) as error:
    st.error(f"Could not analyze the authentication log: {error}")
    st.stop()

st.subheader(f"Loaded log data — {len(events):,} event(s)")
if uploaded_file is not None:
    st.caption(
        f"File: {uploaded_file.name} · "
        f"{uploaded_file.size / (1024 * 1024):.1f} MB"
    )
st.caption("Browse every parsed event below. Use the page controls for large files.")
render_event_table(events, "all_events")

failed_events = [event for event in events if event["status"] == "failed"]
successful_events = [event for event in events if event["status"] == "success"]
source_count = len({event["ip_address"] for event in events})
suspicious_sources = {
    source_ip
    for alert in alerts
    for source_ip in source_ips_for_alert(alert)
}
targeted_accounts = {
    username
    for alert in alerts
    for username in alert["usernames"]
}
quality_warnings = get_data_quality_warnings(events)
chart_stride = max(1, (len(events) + 9999) // 10000)
events_df = event_frame(events[::chart_stride])
failed_by_username = Counter(event["username"] for event in failed_events)
failed_by_ip = Counter(event["ip_address"] for event in failed_events)
allowlisted_sources = allowlist
report_markdown = generate_security_report(
    events,
    alerts,
    threshold=int(threshold),
    window_minutes=int(window_minutes),
    spray_threshold=int(spray_threshold),
    distributed_ip_threshold=int(distributed_ip_threshold),
    allowlist=allowlist,
)

overview_tab, analysis_tab, detection_tab, ip_tab, account_tab, timeline_tab, report_tab, settings_tab = st.tabs([
    "Overview",
    "Live Analysis",
    "Threat Detection",
    "IP Investigation",
    "Account Investigation",
    "Event Timeline",
    "Reports",
    "Settings",
])

with overview_tab:
    st.subheader("Security overview")
    metrics = st.columns(6)
    metrics[0].metric("Login attempts", len(events))
    metrics[1].metric("Failed", len(failed_events))
    metrics[2].metric("Successful", len(successful_events))
    metrics[3].metric("Suspicious IPs", len(suspicious_sources))
    metrics[4].metric("Targeted accounts", len(targeted_accounts))
    metrics[5].metric("Alerts", len(alerts))

    if events:
        left, right = st.columns(2)
        if chart_stride > 1:
            st.caption(
                f"Charts sample every {chart_stride:,}th event for responsiveness; "
                "metrics and detections use the full dataset."
            )
        with left:
            st.markdown("**Authentication outcomes over time**")
            st.plotly_chart(
                px.histogram(
                    events_df,
                    x="Timestamp (UTC)",
                    color="Result",
                    nbins=20,
                    title="Successful and failed logins",
                ),
                width="stretch",
            )
        with right:
            st.markdown("**Top targeted usernames**")
            if not failed_by_username:
                st.info("No failed logins to rank.")
            else:
                account_counts = pd.DataFrame(
                    failed_by_username.most_common(10),
                    columns=["username", "Failed attempts"],
                )
                st.plotly_chart(
                    px.bar(
                        account_counts,
                        x="Failed attempts",
                        y="username",
                        orientation="h",
                        title="Accounts with most failed attempts",
                    ),
                    width="stretch",
                )
        if failed_by_ip:
            ip_counts = pd.DataFrame(
                failed_by_ip.most_common(10),
                columns=["ip_address", "Failed attempts"],
            )
            st.markdown("**Most suspicious source IPs (by failed-attempt volume)**")
            st.plotly_chart(
                px.bar(
                    ip_counts,
                    x="Failed attempts",
                    y="ip_address",
                    orientation="h",
                    title="Source IPs with most failed attempts",
                ),
                width="stretch",
            )
    else:
        st.info("The selected CSV contains no authentication events.")

    if quality_warnings:
        for warning in quality_warnings:
            st.warning(warning)

with analysis_tab:
    st.subheader("Live log analysis")
    st.write(f"Loaded **{len(events)}** normalized authentication event(s).")
    if quality_warnings:
        st.markdown("**Data-quality warnings**")
        for warning in quality_warnings:
            st.warning(warning)
    else:
        st.success("No duplicate rows or out-of-order timestamps were detected.")
    st.write("The complete dataset is browsable in pages above; all parsed events are included in detection.")

with detection_tab:
    st.subheader("Threat detection")
    if not alerts:
        st.success("No events met the configured alert criteria.")
    else:
        severity_order = ["Low", "Medium", "High", "Critical"]
        selected_severities = st.multiselect(
            "Filter by severity",
            severity_order,
            default=severity_order,
        )
        alert_dates = [
            pd.Timestamp(alert["first_seen"]).date()
            for alert in alerts
        ]
        date_filter = st.date_input(
            "Filter by first-seen date",
            value=(min(alert_dates), max(alert_dates)),
        )
        if isinstance(date_filter, tuple) and len(date_filter) == 2:
            start_date, end_date = date_filter
        else:
            start_date = end_date = date_filter

        filtered_alerts = [
            alert
            for alert in alerts
            if alert["severity"] in selected_severities
            and start_date <= pd.Timestamp(alert["first_seen"]).date() <= end_date
        ]
        if filtered_alerts:
            alert_rows = [
                {
                    "Severity": alert["severity"],
                    "Detection": alert["type"],
                    "Source IP(s)": ", ".join(source_ips_for_alert(alert)),
                    "Accounts": ", ".join(alert["usernames"]),
                    "Failed attempts": alert["failed_attempts"],
                    "First seen (UTC)": alert["first_seen"],
                    "Last seen (UTC)": alert["last_seen"],
                    "Why flagged": alert["reason"],
                }
                for alert in filtered_alerts
            ]
            st.dataframe(
                pd.DataFrame(alert_rows),
                width="stretch",
                hide_index=True,
            )
            choices = [
                f'{alert["severity"]} | {alert["type"]} | '
                f'{", ".join(source_ips_for_alert(alert))} | {alert["first_seen"]}'
                for alert in filtered_alerts
            ]
            selected_choice = st.selectbox("Inspect an alert and its evidence", choices)
            selected_alert = filtered_alerts[choices.index(selected_choice)]
            st.info(selected_alert["reason"])
            evidence = selected_alert["evidence"]
            evidence_frame = pd.DataFrame([
                {
                    "Event ID": record["event_id"],
                    "Timestamp (UTC)": record["timestamp"],
                    "Source IP": record["ip_address"],
                    "Username": record["username"],
                    "Result": record["status"].title(),
                }
                for record in evidence
            ])
            st.markdown("**Supporting log records**")
            st.dataframe(evidence_frame, width="stretch", hide_index=True)
            with st.expander("Original evidence records"):
                for record in evidence:
                    st.markdown(f"**Event {record['event_id']}**")
                    st.json(record["raw_record"] or {
                        "timestamp": record["timestamp"],
                        "ip_address": record["ip_address"],
                        "username": record["username"],
                        "status": record["status"],
                    })
        else:
            st.info("No alerts match the selected filters.")

with ip_tab:
    st.subheader("IP investigation")
    ip_addresses = sorted({event["ip_address"] for event in events})
    if not ip_addresses:
        st.info("No source IPs are available to investigate.")
    else:
        selected_ip = st.selectbox("Select a source IP", ip_addresses)
        ip_events = [event for event in events if event["ip_address"] == selected_ip]
        ip_failures = [event for event in ip_events if event["status"] == "failed"]
        ip_successes = [event for event in ip_events if event["status"] == "success"]
        ip_metrics = st.columns(4)
        ip_metrics[0].metric("Total attempts", len(ip_events))
        ip_metrics[1].metric("Failed", len(ip_failures))
        ip_metrics[2].metric("Successful", len(ip_successes))
        ip_metrics[3].metric(
            "Alerts",
            sum(selected_ip in source_ips_for_alert(alert) for alert in alerts),
        )
        st.write(
            "**Accounts seen:** "
            + (", ".join(sorted({event["username"] for event in ip_events})) or "None")
        )
        ip_page_events = render_event_table(ip_events, "ip_events")
        with st.expander("Original CSV records for this IP"):
            for event in ip_page_events:
                st.markdown(f"**Event {event['event_id']}**")
                st.json(event["raw_record"])

with account_tab:
    st.subheader("Account investigation")
    usernames = sorted({event["username"] for event in events})
    if not usernames:
        st.info("No accounts are available to investigate.")
    else:
        selected_username = st.selectbox("Select an account", usernames)
        account_events = [
            event for event in events if event["username"] == selected_username
        ]
        account_failures = [event for event in account_events if event["status"] == "failed"]
        account_successes = [event for event in account_events if event["status"] == "success"]
        account_metrics = st.columns(3)
        account_metrics[0].metric("Total attempts", len(account_events))
        account_metrics[1].metric("Failed", len(account_failures))
        account_metrics[2].metric("Successful", len(account_successes))
        st.write(
            "**Source IPs:** "
            + (", ".join(sorted({event["ip_address"] for event in account_events})) or "None")
        )
        account_page_events = render_event_table(account_events, "account_events")
        with st.expander("Original CSV records for this account"):
            for event in account_page_events:
                st.markdown(f"**Event {event['event_id']}**")
                st.json(event["raw_record"])

with timeline_tab:
    st.subheader("Event timeline")
    if events:
        st.plotly_chart(
            px.scatter(
                events_df,
                x="Timestamp (UTC)",
                y="Username",
                color="Result",
                hover_data=["Event ID", "Source IP"],
                title="Authentication events by account and time",
            ),
            width="stretch",
        )
    else:
        st.info("No events are available for the timeline.")

with report_tab:
    st.subheader("Security reports")
    report_columns = st.columns(2)
    with report_columns[0]:
        st.download_button(
            "Download Markdown report",
            data=report_markdown,
            file_name="security_analysis.md",
            mime="text/markdown",
            width="stretch",
        )
    with report_columns[1]:
        st.download_button(
            "Download PDF incident report",
            data=generate_pdf_report(
                events,
                alerts,
                threshold=int(threshold),
                window_minutes=int(window_minutes),
                spray_threshold=int(spray_threshold),
                distributed_ip_threshold=int(distributed_ip_threshold),
                allowlist=allowlisted_sources,
            ),
            file_name="security_incident_report.pdf",
            mime="application/pdf",
            width="stretch",
        )
    st.markdown(report_markdown)

with settings_tab:
    st.subheader("Detection settings")
    st.write(f"**Repeated failure threshold:** {int(threshold)} attempts in {int(window_minutes)} minutes.")
    st.write(f"**Password spraying:** {int(spray_threshold)} distinct accounts from one source.")
    st.write(f"**Distributed brute force:** {int(threshold)} failures across at least {int(distributed_ip_threshold)} sources.")
    st.write(f"**Allowlisted sources:** {', '.join(allowlisted_sources) if allowlisted_sources else 'None'}")
    st.markdown(
        "- **Low:** repeated failures below the configured brute-force threshold.\n"
        "- **Medium:** a detection threshold is met.\n"
        "- **High:** attempts reach twice the applicable threshold or a successful login follows repeated failures.\n"
        "- **Critical:** attempts reach three times the applicable threshold."
    )
    st.caption(
        "Allowlisted events remain visible in activity tables and reports but do not "
        "contribute to detection alerts. Severity and findings are triage indicators, "
        "not proof of malicious activity."
    )
