"""Command-line entry point for CyberGuard."""
from __future__ import annotations

import argparse
from pathlib import Path
import sys

from detector import analyze_events
from log_parser import parse_log_file
from report_generator import write_csv_report, write_json_report


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Analyze a log file for selected defensive security indicators."
    )
    parser.add_argument("--input", required=True, help="Path to a log file you are authorized to analyze.")
    parser.add_argument("--threshold", type=int, default=5,
                        help="Failed-login count that triggers a finding (default: 5).")
    parser.add_argument("--output-dir", default="reports", help="Directory for generated reports.")
    parser.add_argument("--format", choices=("console", "json", "csv", "both"),
                        default="console", help="Report output format (default: console).")
    return parser


def main() -> int:
    args = build_parser().parse_args()
    if args.threshold < 2:
        print("Error: --threshold must be at least 2.", file=sys.stderr)
        return 2

    input_path = Path(args.input)
    if not input_path.is_file():
        print(f"Error: input file not found: {input_path}", file=sys.stderr)
        return 2

    events, unparsed_count = parse_log_file(input_path)
    findings = analyze_events(events, threshold=args.threshold)

    print(f"CyberGuard analyzed: {input_path}")
    print(f"Parsed events: {len(events)} | Unparsed lines: {unparsed_count}")
    print(f"Findings: {len(findings)}")
    for finding in findings:
        print(f"- [{finding['severity']}] {finding['title']}: {finding['description']}")

    if args.format in ("json", "both", "csv"):
        output_dir = Path(args.output_dir)
        output_dir.mkdir(parents=True, exist_ok=True)
        if args.format in ("json", "both"):
            path = write_json_report(output_dir / "cyberguard_report.json", events, findings, unparsed_count)
            print(f"JSON report: {path}")
        if args.format in ("csv", "both"):
            path = write_csv_report(output_dir / "cyberguard_findings.csv", findings)
            print(f"CSV report: {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
