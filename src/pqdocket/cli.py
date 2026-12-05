# SPDX-License-Identifier: Apache-2.0
import argparse
import json
import sys
from pathlib import Path

from .scanner import scan_path


def main() -> int:
    parser = argparse.ArgumentParser(prog="pqdocket")
    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan", help="Scan a local source directory or file")
    scan.add_argument("target")
    scan.add_argument("--format", choices=("json",), default="json")
    scan.add_argument("--output")
    args = parser.parse_args()
    try:
        report = scan_path(args.target)
    except (OSError, ValueError) as exc:
        print(f"pqdocket: error: {exc}", file=sys.stderr)
        return 2
    rendered = json.dumps(report.to_dict(), indent=2, ensure_ascii=False) + "\n"
    if args.output:
        Path(args.output).write_text(rendered, encoding="utf-8")
        print(f"Report written to {args.output}")
    else:
        print(rendered, end="")
    return 0
