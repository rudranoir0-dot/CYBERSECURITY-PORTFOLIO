import csv
import io
from collections import Counter, defaultdict
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone


REQUIRED_FIELDS = {"timestamp", "ip_address", "username", "status"}
STATUS_ALIASES = {
    "failed": "failed",
    "failure": "failed",
    "denied": "failed",
    "invalid": "failed",
    "unsuccessful": "failed",
    "authentication_failed": "failed",
    "auth_failure": "failed",
    "success": "success",
    "succeeded": "success",
    "successful": "success",
    "allowed": "success",
    "authenticated": "success",
    "authentication_success": "success",
    "auth_success": "success",
}


def parse_auth_logs(log_file, column_mapping=None):
    """Load and validate authentication events from a CSV path or file-like object."""
    with _open_csv_text(log_file) as file:
        sample = file.read(8192)
        file.seek(0)
        return _parse_csv(
            file,
            delimiter=_detect_delimiter(sample),
            column_mapping=column_mapping,
        )


def get_auth_log_columns(log_file):
    """Return normalized CSV headers without requiring the standard column names."""
    with _open_csv_text(log_file) as file:
        sample = file.read(8192)
        file.seek(0)
        reader = csv.reader(file, delimiter=_detect_delimiter(sample))
        try:
            headers = next(reader)
        except StopIteration as error:
            raise ValueError("The CSV file is empty or has no header row.") from error
        return [header.lstrip("\ufeff").strip() for header in headers]


def preview_auth_log_rows(log_file, limit=100):
    """Read a small raw-row preview without loading the complete CSV."""
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
        raise ValueError("limit must be a positive integer.")

    with _open_csv_text(log_file) as file:
        sample = file.read(8192)
        file.seek(0)
        reader = csv.DictReader(file, delimiter=_detect_delimiter(sample))
        if reader.fieldnames is None:
            raise ValueError("The CSV file is empty or has no header row.")
        reader.fieldnames = [
            name.lstrip("\ufeff").strip()
            for name in reader.fieldnames
        ]
        rows = []
        for row in reader:
            if not row:
                continue
            raw_row = {
                key: value
                for key, value in row.items()
                if key is not None
            }
            if None in row:
                raw_row["Extra columns"] = row[None]
            rows.append(raw_row)
            if len(rows) == limit:
                break
        return rows


@contextmanager
def _open_csv_text(log_file):
    if isinstance(log_file, (str, bytes)) or hasattr(log_file, "__fspath__"):
        with open(log_file, "rb") as binary_file:
            prefix = binary_file.read(2)
            binary_file.seek(0)
            encoding = "utf-16" if prefix in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig"
            text_file = io.TextIOWrapper(binary_file, encoding=encoding, newline="")
            try:
                yield text_file
            finally:
                text_file.detach()
        return

    if not hasattr(log_file, "read") or not hasattr(log_file, "seek"):
        raise TypeError("log_file must be a path or a seekable text/binary file.")

    original_position = log_file.tell()
    log_file.seek(0)
    content_type = log_file.read(0)
    log_file.seek(0)
    if isinstance(content_type, str):
        try:
            yield log_file
        finally:
            log_file.seek(original_position)
        return

    prefix = log_file.read(2)
    log_file.seek(0)
    encoding = "utf-16" if prefix in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig"
    text_file = io.TextIOWrapper(log_file, encoding=encoding, newline="")
    try:
        yield text_file
    finally:
        text_file.detach()
        log_file.seek(original_position)


def _detect_delimiter(sample):
    try:
        return csv.Sniffer().sniff(
            sample,
            delimiters=",;\t|",
        ).delimiter
    except csv.Error:
        return ","


def _parse_csv(file, delimiter=",", column_mapping=None):
    reader = csv.DictReader(
        file,
        delimiter=delimiter,
    )
    if reader.fieldnames is None:
        raise ValueError("The CSV file is empty or has no header row.")
    reader.fieldnames = [name.lstrip("\ufeff").strip() for name in reader.fieldnames]

    mapping = (
        {field: field for field in REQUIRED_FIELDS}
        if column_mapping is None
        else column_mapping
    )
    unexpected_fields = set(mapping).difference(REQUIRED_FIELDS)
    if unexpected_fields:
        fields = ", ".join(sorted(unexpected_fields))
        raise ValueError(f"Unsupported authentication fields were mapped: {fields}.")
    unmapped_fields = REQUIRED_FIELDS.difference(mapping)
    if unmapped_fields:
        fields = ", ".join(sorted(unmapped_fields))
        raise ValueError(f"No source columns were mapped for: {fields}.")
    missing_columns = set(mapping.values()).difference(reader.fieldnames)
    if missing_columns:
        fields = ", ".join(sorted(missing_columns))
        raise ValueError(f"Mapped CSV columns were not found: {fields}.")
    if len(set(mapping.values())) != len(mapping):
        raise ValueError("Each authentication field must map to a different CSV column.")

    events = []
    for line_number, row in enumerate(reader, start=2):
        if None in row:
            raise ValueError(f"CSV row {line_number} has more columns than the header.")
        if not row or all(value is None or not value.strip() for value in row.values()):
            continue

        values = {
            field: (row[source_column] or "").strip()
            for field, source_column in mapping.items()
        }
        if any(not values[field] for field in REQUIRED_FIELDS):
            raise ValueError(f"CSV row {line_number} has an empty required value.")

        try:
            timestamp = datetime.fromisoformat(
                values["timestamp"].replace("Z", "+00:00")
            )
        except ValueError as error:
            raise ValueError(
                f"CSV row {line_number} has an invalid ISO-8601 timestamp."
            ) from error

        raw_status = values["status"].lower()
        status = STATUS_ALIASES.get(raw_status)
        if status is None:
            raise ValueError(
                f"CSV row {line_number} has unsupported status {values['status']!r}; "
                "expected a failed/denied or successful/allowed outcome."
            )

        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=timezone.utc)
        else:
            timestamp = timestamp.astimezone(timezone.utc)

        events.append({
            "event_id": len(events) + 1,
            "timestamp": timestamp,
            "ip_address": values["ip_address"],
            "username": values["username"],
            "status": status,
            "raw_record": row,
        })

    return events


def _validate_settings(
    threshold,
    window_minutes,
    spray_threshold,
    distributed_ip_threshold,
):
    for name, value in (
        ("threshold", threshold),
        ("window_minutes", window_minutes),
        ("spray_threshold", spray_threshold),
    ):
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            raise ValueError(f"{name} must be a positive integer.")
    if (
        isinstance(distributed_ip_threshold, bool)
        or not isinstance(distributed_ip_threshold, int)
        or distributed_ip_threshold < 2
    ):
        raise ValueError("distributed_ip_threshold must be an integer of at least 2.")


def _peak_window(events, window):
    """Return the densest inclusive time window from chronologically sorted events."""
    left = 0
    best_start = 0
    best_end = 0
    for right, event in enumerate(events):
        while event["timestamp"] - events[left]["timestamp"] > window:
            left += 1
        if right - left + 1 > best_end - best_start:
            best_start, best_end = left, right + 1
    return events[best_start:best_end]


def _severity_for_count(count, threshold):
    if count >= threshold * 3:
        return "Critical"
    if count >= threshold * 2:
        return "High"
    return "Medium"


def analyze_events(
    events,
    threshold=5,
    window_minutes=5,
    spray_threshold=3,
    distributed_ip_threshold=3,
    allowlist=None,
):
    """Detect brute force, password spraying, distributed attempts, and post-failure success."""
    _validate_settings(
        threshold,
        window_minutes,
        spray_threshold,
        distributed_ip_threshold,
    )
    window = timedelta(minutes=window_minutes)
    allowed_sources = {
        str(ip_address).strip().casefold()
        for ip_address in (allowlist or [])
        if str(ip_address).strip()
    }

    failures_by_ip = defaultdict(list)
    failures_by_username = defaultdict(list)
    events_by_identity = defaultdict(list)
    for event in events:
        if event["ip_address"].casefold() in allowed_sources:
            continue
        events_by_identity[(event["ip_address"], event["username"])].append(event)
        if event["status"] == "failed":
            failures_by_ip[event["ip_address"]].append(event)
            failures_by_username[event["username"]].append(event)

    alerts = []
    for ip_address, failures in failures_by_ip.items():
        failures.sort(key=lambda event: event["timestamp"])

        peak = _peak_window(failures, window)
        if len(peak) >= threshold:
            alerts.append(_make_alert(
                "Brute force",
                ip_address,
                peak,
                window_minutes,
                _severity_for_count(len(peak), threshold),
                reason=(
                    f"{len(peak)} failed login attempts from {ip_address} occurred "
                    f"within {window_minutes} minutes."
                ),
            ))
        elif len(peak) >= 3:
            alerts.append(_make_alert(
                "Repeated failures",
                ip_address,
                peak,
                window_minutes,
                "Low",
                reason=(
                    f"{len(peak)} failed login attempts from {ip_address} occurred "
                    f"within {window_minutes} minutes, below the brute-force threshold "
                    f"of {threshold}."
                ),
            ))

        left = 0
        usernames = Counter()
        spray_peak_start = 0
        spray_peak_end = 0
        spray_peak_username_count = 0
        for right, event in enumerate(failures):
            usernames[event["username"]] += 1
            while event["timestamp"] - failures[left]["timestamp"] > window:
                old_username = failures[left]["username"]
                usernames[old_username] -= 1
                if usernames[old_username] == 0:
                    del usernames[old_username]
                left += 1

            if (
                len(usernames) > spray_peak_username_count
                or (
                    len(usernames) == spray_peak_username_count
                    and right - left + 1 > spray_peak_end - spray_peak_start
                )
            ):
                spray_peak_start, spray_peak_end = left, right + 1
                spray_peak_username_count = len(usernames)

        spray_peak = failures[spray_peak_start:spray_peak_end]
        spray_usernames = {event["username"] for event in spray_peak}
        if len(spray_usernames) >= spray_threshold:
            alerts.append(_make_alert(
                "Password spraying",
                ip_address,
                spray_peak,
                window_minutes,
                _severity_for_count(len(spray_usernames), spray_threshold),
                reason=(
                    f"{len(spray_usernames)} distinct accounts received "
                    f"{len(spray_peak)} failed login attempts from {ip_address} "
                    f"within {window_minutes} minutes."
                ),
            ))

    for username, failures in failures_by_username.items():
        failures.sort(key=lambda event: event["timestamp"])
        left = 0
        active_sources = Counter()
        best_start = 0
        best_end = 0
        best_attempt_count = 0

        for right, event in enumerate(failures):
            active_sources[event["ip_address"]] += 1
            while event["timestamp"] - failures[left]["timestamp"] > window:
                old_source = failures[left]["ip_address"]
                active_sources[old_source] -= 1
                if active_sources[old_source] == 0:
                    del active_sources[old_source]
                left += 1

            attempt_count = right - left + 1
            if (
                len(active_sources) >= distributed_ip_threshold
                and attempt_count > best_attempt_count
            ):
                best_start, best_end = left, right + 1
                best_attempt_count = attempt_count

        peak = failures[best_start:best_end]
        source_ips = sorted({event["ip_address"] for event in peak})
        if len(peak) >= threshold and len(source_ips) >= distributed_ip_threshold:
            alert = _make_alert(
                "Distributed brute force",
                "Multiple sources",
                peak,
                window_minutes,
                _severity_for_count(len(peak), threshold),
                reason=(
                    f"Account {username} received {len(peak)} failed login attempts "
                    f"from {len(source_ips)} source IPs within {window_minutes} minutes."
                ),
            )
            alert["source_ips"] = source_ips
            alert["distinct_sources"] = len(source_ips)
            alerts.append(alert)

    for (ip_address, username), identity_events in events_by_identity.items():
        identity_events.sort(key=lambda event: event["timestamp"])
        recent_failures = []
        for event in identity_events:
            if event["status"] == "failed":
                recent_failures.append(event)
                continue

            recent_failures = [
                failure
                for failure in recent_failures
                if event["timestamp"] - failure["timestamp"] <= window
            ]
            if len(recent_failures) >= threshold:
                severity = _severity_for_count(len(recent_failures), threshold)
                if severity == "Medium":
                    severity = "High"
                alert = _make_alert(
                    "Successful login after failures",
                    ip_address,
                    recent_failures,
                    window_minutes,
                    severity,
                    reason=(
                        f"A successful login to account {username} from {ip_address} "
                        f"followed {len(recent_failures)} failures within "
                        f"{window_minutes} minutes."
                    ),
                    last_seen=event["timestamp"],
                    evidence_events=[*recent_failures, event],
                )
                alert["success_at"] = event["timestamp"].isoformat()
                alerts.append(alert)
                recent_failures = []

    return sorted(alerts, key=lambda alert: (
        alert["ip_address"],
        alert["type"],
    ))


def _make_alert(
    alert_type,
    ip_address,
    events,
    window_minutes,
    severity,
    last_seen=None,
    reason=None,
    evidence_events=None,
):
    usernames = sorted({event["username"] for event in events})
    evidence_events = evidence_events if evidence_events is not None else events
    return {
        "type": alert_type,
        "ip_address": ip_address,
        "failed_attempts": len(events),
        "distinct_usernames": len(usernames),
        "usernames": usernames,
        "window_minutes": window_minutes,
        "first_seen": events[0]["timestamp"].isoformat(),
        "last_seen": (last_seen or events[-1]["timestamp"]).isoformat(),
        "severity": severity,
        "reason": reason or f"{alert_type} pattern detected from {ip_address}.",
        "event_ids": [
            event["event_id"]
            for event in evidence_events
            if "event_id" in event
        ],
        "evidence": [
            {
                "event_id": event.get("event_id"),
                "timestamp": event["timestamp"].isoformat(),
                "ip_address": event["ip_address"],
                "username": event["username"],
                "status": event["status"],
                "raw_record": event.get("raw_record"),
            }
            for event in evidence_events
        ],
    }


def analyze_logs(
    log_file,
    threshold=5,
    window_minutes=5,
    spray_threshold=3,
    distributed_ip_threshold=3,
    allowlist=None,
):
    """Read a CSV file and return alerts; retained as the original public entry point."""
    events = parse_auth_logs(log_file)
    return analyze_events(
        events,
        threshold=threshold,
        window_minutes=window_minutes,
        spray_threshold=spray_threshold,
        distributed_ip_threshold=distributed_ip_threshold,
        allowlist=allowlist,
    )
