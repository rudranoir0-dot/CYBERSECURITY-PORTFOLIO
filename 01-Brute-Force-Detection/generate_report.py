import argparse
from pathlib import Path

from src.detector import analyze_events, parse_auth_logs
from src.pdf_report import generate_pdf_report
from src.report import generate_security_report


def main():
    parser = argparse.ArgumentParser(
        description="Analyze authentication logs and write a Markdown security report."
    )
    parser.add_argument("--input", default="logs/auth_logs.csv", help="Input authentication CSV")
    parser.add_argument(
        "--output",
        default="reports/security_analysis.md",
        help="Output Markdown report path",
    )
    parser.add_argument(
        "--pdf-output",
        default="reports/security_incident_report.pdf",
        help="Output PDF incident report path",
    )
    parser.add_argument("--threshold", type=int, default=5, help="Failed-attempt threshold")
    parser.add_argument("--window-minutes", type=int, default=5, help="Detection window")
    parser.add_argument(
        "--spray-threshold",
        type=int,
        default=3,
        help="Distinct accounts required for a password-spraying alert",
    )
    parser.add_argument(
        "--distributed-ip-threshold",
        type=int,
        default=3,
        help="Distinct source IPs required for a distributed brute-force alert",
    )
    parser.add_argument(
        "--allowlist",
        default="",
        help="Comma-separated source IPs excluded from detections",
    )
    args = parser.parse_args()
    allowlist = [ip_address.strip() for ip_address in args.allowlist.split(",") if ip_address.strip()]

    try:
        events = parse_auth_logs(args.input)
        alerts = analyze_events(
            events,
            threshold=args.threshold,
            window_minutes=args.window_minutes,
            spray_threshold=args.spray_threshold,
            distributed_ip_threshold=args.distributed_ip_threshold,
            allowlist=allowlist,
        )
    except (OSError, ValueError) as error:
        parser.error(str(error))

    report = generate_security_report(
        events,
        alerts,
        threshold=args.threshold,
        window_minutes=args.window_minutes,
        spray_threshold=args.spray_threshold,
        distributed_ip_threshold=args.distributed_ip_threshold,
        allowlist=allowlist,
    )
    output_path = Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(report, encoding="utf-8")
    pdf_output_path = Path(args.pdf_output)
    pdf_output_path.parent.mkdir(parents=True, exist_ok=True)
    pdf_output_path.write_bytes(generate_pdf_report(
        events,
        alerts,
        threshold=args.threshold,
        window_minutes=args.window_minutes,
        spray_threshold=args.spray_threshold,
        distributed_ip_threshold=args.distributed_ip_threshold,
        allowlist=allowlist,
    ))
    print(f"Markdown report written to {output_path}")
    print(f"PDF incident report written to {pdf_output_path}")


if __name__ == "__main__":
    main()
