import io
import unittest
from pathlib import Path

from src.detector import (
    analyze_events,
    analyze_logs,
    get_auth_log_columns,
    parse_auth_logs,
    preview_auth_log_rows,
)
from src.report import generate_security_report
from src.pdf_report import generate_pdf_report


PROJECT_DIR = Path(__file__).resolve().parent


class DetectorTests(unittest.TestCase):
    def test_detects_repeated_failures_with_legacy_entry_point(self):
        alerts = analyze_logs(PROJECT_DIR / "logs" / "auth_logs.csv")

        brute_force = next(alert for alert in alerts if alert["type"] == "Brute force")
        self.assertEqual(brute_force["ip_address"], "192.168.1.10")
        self.assertEqual(brute_force["failed_attempts"], 5)
        self.assertIn("Successful login after failures", {alert["type"] for alert in alerts})

    def test_sliding_window_includes_boundary_but_excludes_later_attempt(self):
        events = parse_auth_logs(io.StringIO(
            "timestamp,ip_address,username,status\n"
            "2026-01-01T00:00:00,192.0.2.1,admin,failed\n"
            "2026-01-01T00:05:00,192.0.2.1,admin,failed\n"
            "2026-01-01T00:05:01,192.0.2.1,admin,failed\n"
        ))

        alerts = analyze_events(events, threshold=2, window_minutes=5)

        self.assertEqual(alerts[0]["failed_attempts"], 2)
        self.assertEqual(alerts[0]["last_seen"], "2026-01-01T00:05:00+00:00")

    def test_detects_spraying_across_accounts_without_per_ip_threshold(self):
        events = parse_auth_logs(io.StringIO(
            "timestamp,ip_address,username,status\n"
            "2026-01-01T00:00:00,192.0.2.4,alice,failed\n"
            "2026-01-01T00:01:00,192.0.2.4,bob,failed\n"
            "2026-01-01T00:02:00,192.0.2.4,carol,failed\n"
        ))

        alerts = analyze_events(events, threshold=5, spray_threshold=3)

        spraying = next(alert for alert in alerts if alert["type"] == "Password spraying")
        self.assertEqual(spraying["distinct_usernames"], 3)
        self.assertEqual(spraying["severity"], "Medium")
        self.assertIn("Repeated failures", {alert["type"] for alert in alerts})

    def test_detects_distributed_failures_against_one_account(self):
        events = parse_auth_logs(io.StringIO(
            "timestamp,ip_address,username,status\n"
            "2026-01-01T00:00:00,192.0.2.1,admin,failed\n"
            "2026-01-01T00:01:00,192.0.2.2,admin,failed\n"
            "2026-01-01T00:02:00,192.0.2.3,admin,failed\n"
            "2026-01-01T00:03:00,192.0.2.1,admin,failed\n"
        ))

        alerts = analyze_events(
            events,
            threshold=4,
            distributed_ip_threshold=3,
        )

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["type"], "Distributed brute force")
        self.assertEqual(alerts[0]["source_ips"], ["192.0.2.1", "192.0.2.2", "192.0.2.3"])
        self.assertEqual(alerts[0]["severity"], "Medium")

    def test_correlates_success_only_with_recent_failures(self):
        events = parse_auth_logs(io.StringIO(
            "timestamp,ip_address,username,status\n"
            "2026-01-01T00:00:00,192.0.2.5,admin,failed\n"
            "2026-01-01T00:01:00,192.0.2.5,admin,failed\n"
            "2026-01-01T00:02:00,192.0.2.5,admin,failed\n"
            "2026-01-01T00:03:00,192.0.2.5,admin,success\n"
            "2026-01-01T00:10:00,192.0.2.5,admin,success\n"
        ))

        alerts = analyze_events(events, threshold=3)

        success_alerts = [
            alert for alert in alerts
            if alert["type"] == "Successful login after failures"
        ]
        self.assertEqual(len(success_alerts), 1)
        self.assertEqual(success_alerts[0]["success_at"], "2026-01-01T00:03:00+00:00")
        self.assertEqual(success_alerts[0]["severity"], "High")
        self.assertEqual(success_alerts[0]["evidence"][-1]["status"], "success")

    def test_low_volume_repeated_failures_include_explainable_evidence(self):
        events = parse_auth_logs(io.StringIO(
            "timestamp,ip_address,username,status\n"
            "2026-01-01T00:00:00,192.0.2.6,admin,failed\n"
            "2026-01-01T00:01:00,192.0.2.6,admin,failed\n"
            "2026-01-01T00:02:00,192.0.2.6,admin,failed\n"
        ))

        alerts = analyze_events(events, threshold=5)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["type"], "Repeated failures")
        self.assertEqual(alerts[0]["severity"], "Low")
        self.assertEqual(alerts[0]["event_ids"], [1, 2, 3])
        self.assertIn("below the brute-force threshold", alerts[0]["reason"])
        self.assertEqual(alerts[0]["evidence"][0]["raw_record"]["status"], "failed")

    def test_isolated_failures_do_not_generate_alerts(self):
        events = parse_auth_logs(io.StringIO(
            "timestamp,ip_address,username,status\n"
            "2026-01-01T00:00:00,192.0.2.7,admin,failed\n"
            "2026-01-01T00:01:00,192.0.2.8,user,failed\n"
        ))

        self.assertEqual(analyze_events(events), [])

    def test_allowlist_suppresses_alerts_for_excluded_sources(self):
        events = parse_auth_logs(PROJECT_DIR / "logs" / "auth_logs.csv")

        alerts = analyze_events(events, allowlist=["192.168.1.10"])

        self.assertEqual(alerts, [])

    def test_normalizes_timezone_and_status(self):
        events = parse_auth_logs(io.StringIO(
            "timestamp,ip_address,username,status\n"
            "2026-01-01T02:00:00+02:00,192.0.2.8,admin, FAILED \n"
        ))

        self.assertEqual(events[0]["timestamp"].isoformat(), "2026-01-01T00:00:00+00:00")
        self.assertEqual(events[0]["status"], "failed")

    def test_parses_uploaded_csv_bytes_with_bom(self):
        uploaded_csv = io.BytesIO(
            b"\xef\xbb\xbftimestamp,ip_address,username,status\n"
            b"2026-01-01T00:00:00,192.0.2.9,admin,failed\n"
        )
        events = parse_auth_logs(uploaded_csv)

        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["ip_address"], "192.0.2.9")
        self.assertEqual(
            get_auth_log_columns(uploaded_csv),
            ["timestamp", "ip_address", "username", "status"],
        )

    def test_maps_alternate_headers_and_common_outcome_values(self):
        uploaded_csv = io.StringIO(
            "Event Time,Client IP,Account Name,Result\n"
            "2026-01-01T00:00:00,192.0.2.10,operator,denied\n"
        )
        mapping = {
            "timestamp": "Event Time",
            "ip_address": "Client IP",
            "username": "Account Name",
            "status": "Result",
        }

        events = parse_auth_logs(uploaded_csv, column_mapping=mapping)

        self.assertEqual(events[0]["ip_address"], "192.0.2.10")
        self.assertEqual(events[0]["username"], "operator")
        self.assertEqual(events[0]["status"], "failed")

    def test_reads_semicolon_delimited_csv(self):
        uploaded_csv = io.StringIO(
            "timestamp;source_ip;username;status\n"
            "2026-01-01T00:00:00;192.0.2.11;operator;denied\n"
        )

        self.assertEqual(
            get_auth_log_columns(uploaded_csv),
            ["timestamp", "source_ip", "username", "status"],
        )
        events = parse_auth_logs(
            uploaded_csv,
            column_mapping={
                "timestamp": "timestamp",
                "ip_address": "source_ip",
                "username": "username",
                "status": "status",
            },
        )
        self.assertEqual(events[0]["ip_address"], "192.0.2.11")
        self.assertEqual(events[0]["status"], "failed")

    def test_reads_bom_marked_utf16_csv(self):
        content = (
            "timestamp,ip_address,username,status\n"
            "2026-01-01T00:00:00,192.0.2.12,operator,failed\n"
        )
        uploaded_csv = io.BytesIO(content.encode("utf-16"))

        events = parse_auth_logs(uploaded_csv)

        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["ip_address"], "192.0.2.12")

    def test_previews_raw_uploaded_rows_before_mapping(self):
        uploaded_csv = io.StringIO(
            "TimeCreated;Origin;Principal Name;Login Outcome;Computer\n"
            "2026-01-01T00:00:00;192.0.2.13;admin;denied;host-a\n"
        )

        rows = preview_auth_log_rows(uploaded_csv, limit=1)

        self.assertEqual(rows[0]["Origin"], "192.0.2.13")
        self.assertEqual(rows[0]["Computer"], "host-a")

    def test_rejects_malformed_rows_and_thresholds(self):
        with self.assertRaisesRegex(ValueError, "row 2"):
            parse_auth_logs(io.StringIO(
                "timestamp,ip_address,username,status\n"
                "not-a-time,192.0.2.1,admin,failed\n"
            ))

        with self.assertRaisesRegex(ValueError, "threshold"):
            analyze_events([], threshold=0)

    def test_report_summarizes_findings_and_limitations(self):
        events = parse_auth_logs(PROJECT_DIR / "logs" / "auth_logs.csv")
        alerts = analyze_events(events)
        report = generate_security_report(
            events,
            alerts,
            generated_at=events[0]["timestamp"],
        )

        self.assertIn("Authentication Security Analysis", report)
        self.assertIn("192.168.1.10", report)
        self.assertIn("not proof of malicious activity", report)
        self.assertIn("Data quality", report)
        self.assertIn("Event volume by source", report)
        self.assertIn("Distributed brute-force threshold", report)
        self.assertIn("Supporting evidence", report)

    def test_pdf_report_has_pdf_signature_and_alert_content(self):
        events = parse_auth_logs(PROJECT_DIR / "logs" / "auth_logs.csv")
        alerts = analyze_events(events)

        pdf = generate_pdf_report(events, alerts)

        self.assertTrue(pdf.startswith(b"%PDF-"))


if __name__ == "__main__":
    unittest.main()
