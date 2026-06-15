#!/usr/bin/env python3
"""
audit-logs-analysis  -  ICT log analysis and dashboard generator
Automatically detects Cisco Meraki, Sophos, and Microsoft 365 log files
in the current directory and produces a styled Excel dashboard.

Usage:
  python analyse.py
  python analyse.py --months "April 2026"
  python analyse.py --months "April 2026, May 2026"
  python analyse.py --dir /path/to/logs
  python analyse.py --out report.xlsx
  python analyse.py --list
  python analyse.py -h

Options:
  --months   Month(s) to label the report (prompted if omitted)
  --dir      Directory containing log files (default: current directory)
  --out      Output Excel filename (default: ICT_Dashboard_<month>.xlsx)
  --list     List detected log files and exit without building the report
  -h/--help  Show this message and exit
"""

import sys
import argparse
from pathlib import Path

from parsers.detector import detect_logs
from builders.excel import build_workbook


def parse_args():
    p = argparse.ArgumentParser(
        prog="analyse.py",
        description="ICT log analysis - Meraki, Sophos, M365 and more",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
        add_help=False,
    )
    p.add_argument("--months", type=str, help="Month(s) covered, e.g. 'April 2026'")
    p.add_argument("--dir", type=str, default=".", help="Directory to scan for log files")
    p.add_argument("--out", type=str, help="Output .xlsx filename")
    p.add_argument("--list", action="store_true", help="List detected log files and exit")
    p.add_argument("-h", "--help", action="store_true", help="Show help and exit")
    return p.parse_args()


def prompt_months():
    print("\n  ICT Log Dashboard Generator")
    print("  " + "─" * 36)
    raw = input("  Month(s) covered (e.g. April 2026 or April 2026, May 2026): ").strip()
    return raw if raw else "Unspecified"


def main():
    args = parse_args()

    if args.help:
        print(__doc__)
        sys.exit(0)

    log_dir = Path(args.dir).resolve()
    if not log_dir.is_dir():
        print(f"  Error: '{log_dir}' is not a directory.")
        sys.exit(1)

    print(f"\n  Scanning: {log_dir}")
    detected = detect_logs(log_dir)

    if not detected:
        print("  No recognised log files found.")
        print("  Supported: .csv, .log, .json, .txt, .xlsx, .xml, .syslog, .tsv")
        sys.exit(0)

    if args.list:
        print(f"\n  Found {len(detected)} log file(s):\n")
        for src in detected:
            print(f"    [{src['source'].upper():10}]  {src['file'].name}  ({src['rows']} rows)")
        print()
        sys.exit(0)

    months = args.months if args.months else prompt_months()
    label = months.replace(",", "-").replace(" ", "_")
    out_path = Path(args.out) if args.out else log_dir / f"ICT_Dashboard_{label}.xlsx"

    print(f"\n  Period  : {months}")
    print(f"  Sources : {len(detected)} file(s) detected")
    for src in detected:
        print(f"            [{src['source'].upper():10}]  {src['file'].name}")
    print(f"  Output  : {out_path.name}\n")

    build_workbook(detected, months, out_path)

    print(f"  Done - {out_path.name}\n")


if __name__ == "__main__":
    main()
