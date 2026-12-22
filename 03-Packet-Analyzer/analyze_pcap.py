"""CLI entry point for analyzing .pcap captures and exporting reports."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from src.analyzer import analyze_pcap_file
from src.report import write_reports


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Analyze a libpcap (.pcap) capture for network anomalies and generate forensic reports."
    )
    parser.add_argument(
        "input",
        nargs="?",
        default="samples/02_port_scan_and_syn_burst.pcap",
        help="Path to the .pcap file to analyze",
    )
    parser.add_argument(
        "--md-out",
        default="reports/pcap_forensics_report.md",
        help="Path to save the Markdown report",
    )
    parser.add_argument(
        "--json-out",
        default=None,
        help="Optional path to save the full JSON output",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    input_path = Path(args.input)
    if not input_path.is_file():
        print(f"Error: PCAP file not found: {input_path}", file=sys.stderr)
        return 1

    analysis = analyze_pcap_file(str(input_path))
    written = write_reports(analysis, markdown_path=args.md_out, json_path=args.json_out)

    print(f"Capture    : {analysis['file']['filename']}")
    print(f"Packets    : {analysis['summary']['total_packets']} ({analysis['summary']['total_bytes']:,} bytes)")
    print(f"Protocols  : {analysis['summary']['protocol_distribution']}")
    print(f"Risk Score : {analysis['risk_score']} / 100")
    print(f"Verdict    : {analysis['verdict']['label']}")
    print(f"Findings   : {len(analysis['findings'])}")
    for f in analysis["findings"]:
        print(f"  - [{f['severity'].upper():8s}] {f['rule_id']} (+{f['score_impact']}) {f['title']}")
    for fmt, out_path in written.items():
        print(f"Saved {fmt:8s}: {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
