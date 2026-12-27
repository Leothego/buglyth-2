"""
Command-line entrypoint: run the full analysis pipeline against a local
repository path and print a human-readable senior-engineer-style report
(plus optional JSON for the future API/frontend to consume).
"""
from __future__ import annotations

import argparse
import json
import sys

from .pipeline.orchestrator import analyze_repository

SEVERITY_ICON = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵", "info": "⚪"}


def print_human_report(report_dict: dict, max_findings: int = 25) -> None:
    print("=" * 78)
    print(f"  CodeSentinel Analysis Report — {report_dict['root']}")
    print("=" * 78)
    print(f"Files analyzed : {report_dict['total_files_analyzed']}")
    print(f"Lines of code  : {report_dict['total_loc']}")
    print(f"Languages      : {report_dict['language_summary']}")
    print(f"Analysis time  : {report_dict['analysis_seconds']}s")
    print(f"Health score   : {report_dict['health_score']}/100")
    print(f"Severity mix   : {report_dict['severity_counts']}")
    print(f"Category mix   : {report_dict['category_counts']}")
    print("-" * 78)
    print(f"Top prioritized findings (showing up to {max_findings}):\n")

    for f in report_dict["findings"][:max_findings]:
        icon = SEVERITY_ICON.get(f["severity"], "⚪")
        print(f"{icon} [{(f['severity'] or 'n/a').upper()}] {f['title']}")
        print(f"   {f['file']}:{f['line_start']}")
        print(f"   {f['explanation']}")
        print(f"   Fix: {f['recommendation']}")
        if f.get("fix_code"):
            for line in f["fix_code"].splitlines():
                print(f"     | {line}")
        print(f"   Estimated fix time: {f['estimated_fix_minutes']} min | Priority score: {f['priority_score']}")
        print()


def main() -> None:
    parser = argparse.ArgumentParser(description="CodeSentinel — AI software engineering review pipeline")
    parser.add_argument("path", help="Path to the repository/folder to analyze")
    parser.add_argument("--json", action="store_true", help="Print raw JSON instead of the human report")
    parser.add_argument("--out", help="Write JSON report to this file path")
    parser.add_argument("--max-findings", type=int, default=25)
    args = parser.parse_args()

    report = analyze_repository(args.path)
    report_dict = report.to_dict()

    if args.out:
        with open(args.out, "w") as f:
            json.dump(report_dict, f, indent=2)

    if args.json:
        json.dump(report_dict, sys.stdout, indent=2)
        print()
    else:
        print_human_report(report_dict, max_findings=args.max_findings)


if __name__ == "__main__":
    main()
