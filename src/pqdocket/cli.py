# SPDX-License-Identifier: Apache-2.0
import argparse
import json
import sys
from pathlib import Path
from typing import Any

from .cbom import CbomError, import_cboms, report_to_cbom
from .scanner import scan_path


def _emit(data: dict[str, Any], output: str | None, label: str) -> None:
    rendered = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
    if output:
        Path(output).write_text(rendered, encoding="utf-8")
        print(f"{label} written to {output}")
    else:
        print(rendered, end="")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="pqdocket")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="Scan a local source directory or file")
    scan.add_argument("target")
    scan.add_argument("--format", choices=("json", "cbom"), default="json",
                      help="json: pqdocket report (default); cbom: CycloneDX 1.7 CBOM")
    scan.add_argument("--output")

    imp = sub.add_parser("import", help="Import CycloneDX CBOMs into a normalized inventory")
    imp.add_argument("cboms", nargs="+", help="CycloneDX 1.6 or 1.7 JSON files")
    imp.add_argument("--output")

    args = parser.parse_args(argv)
    try:
        if args.command == "import":
            _emit(import_cboms(args.cboms).to_dict(), args.output, "Inventory")
            return 0
        report = scan_path(args.target)
    except (OSError, ValueError) as exc:  # CbomError is a ValueError
        kind = "import" if isinstance(exc, CbomError) else "error"
        print(f"pqdocket: {kind}: {exc}", file=sys.stderr)
        return 2
    if args.format == "cbom":
        _emit(report_to_cbom(report), args.output, "CBOM")
    else:
        _emit(report.to_dict(), args.output, "Report")
    return 0
