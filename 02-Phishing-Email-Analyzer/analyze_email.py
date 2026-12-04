"""CLI entry point for triaging .eml files and generating Markdown/JSON reports."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from src.analyzer import analyze_email_file
from src.report import write_reports


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Analyze an .eml file for phishing indicators and generate triage reports."
    )
    parser.add_argument(
        "input",
        nargs="?",
        default="samples/02_credential_harvest.eml",
        help="Path to the .eml file to analyze (default: samples/02_credential_harvest.eml)",
    )
    parser.add_argument(
        "--org-domain",
        default=None,
        help="Optional organization domain to monitor for lookalike spoofing (e.g., acme-corp.com)",
    )
    parser.add_argument(
        "--md-out",
        default="reports/triage_report.md",
        help="Path to write the Markdown triage report (default: reports/triage_report.md)",
    )
    parser.add_argument(
        "--json-out",
        default=None,
        help="Optional path to write the full JSON analysis output",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    input_path = Path(args.input)
    if not input_path.is_file():
        print(f"Error: file not found: {input_path}", file=sys.stderr)
        return 1

    analysis = analyze_email_file(str(input_path), org_domain=args.org_domain)
    written = write_reports(analysis, markdown_path=args.md_out, json_path=args.json_out)

    print(f"File       : {analysis['file']['filename']}")
    print(f"Risk Score : {analysis['risk_score']} / 100")
    print(f"Verdict    : {analysis['verdict']['label']}")
    print(
        "Auth       : "
        f"SPF={analysis['authentication']['spf']['status'].upper()} | "
        f"DKIM={analysis['authentication']['dkim']['status'].upper()} | "
        f"DMARC={analysis['authentication']['dmarc']['status'].upper()}"
    )
    print(f"Findings   : {len(analysis['findings'])}")
    for finding in analysis["findings"]:
        print(
            f"  - [{finding['severity'].upper():8s}] {finding['rule_id']} (+{finding['score_impact']}) {finding['title']}"
        )
    for fmt, out_path in written.items():
        print(f"Saved {fmt:8s}: {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
