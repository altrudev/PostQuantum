# SPDX-License-Identifier: Apache-2.0
"""Build the evidence record for a pqdocket release (roadmap F6).

Describes the release itself: source commit, test results, rule set, schema and
artifact hashes. It is not an assessment of any system pqdocket scans. Standard
library only, so it runs anywhere the release is built.

Usage:
  python scripts/release_evidence.py --dist dist --junit junit.xml --out release-evidence.json
"""
from __future__ import annotations

import argparse
import hashlib
import json
import platform
import subprocess
import sys
import xml.etree.ElementTree as ET
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
RECORD_VERSION = "1.0.0"
STATEMENT = (
    "This record describes this pqdocket release only: what was built, from which commit, "
    "and which tests passed. It is not an assessment of any system that pqdocket scans, and "
    "it does not vouch for any user's verdicts."
)
LIMITATIONS = [
    "Lexical discovery only; findings do not establish runtime use.",
    "Test results cover the fixtures in the repository at this commit, not all real-world code.",
    ("Built on the maintainer's machine with scripts/release.sh, not in hosted CI. Artifact hashes are "
     "listed here and in SHA256SUMS; when the release is signed, release-signature.json covers this "
     "file and the packages."),
]


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def git(*args: str) -> str:
    try:
        return subprocess.run(["git", *args], cwd=ROOT, check=True, capture_output=True,
                              text=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return ""


def test_results(junit: Path) -> dict[str, int]:
    root = ET.parse(junit).getroot()
    suites = [root] if root.tag == "testsuite" else list(root.iter("testsuite"))
    totals = {"total": 0, "failures": 0, "errors": 0, "skipped": 0}
    for suite in suites:
        totals["total"] += int(suite.get("tests", 0))
        totals["failures"] += int(suite.get("failures", 0))
        totals["errors"] += int(suite.get("errors", 0))
        totals["skipped"] += int(suite.get("skipped", 0))
    totals["passed"] = totals["total"] - totals["failures"] - totals["errors"] - totals["skipped"]
    return totals


def build_record(dist: Path, junit: Path) -> dict[str, Any]:
    sys.path.insert(0, str(ROOT / "src"))
    from pqdocket import __version__
    from pqdocket.rules import RULES
    from pqdocket.scanner import SCHEMA_VERSION

    artifacts = sorted(p for p in dist.iterdir() if p.is_file()) if dist.is_dir() else []
    schema = ROOT / "schemas" / "scan-report.schema.json"
    return {
        "record_type": "pqdocket-release-evidence",
        "record_version": RECORD_VERSION,
        "statement": STATEMENT,
        "project": {"name": "pqdocket", "version": __version__,
                    "repository": "https://github.com/altrudev/PostQuantum"},
        "source": {
            "commit": git("rev-parse", "HEAD"),
            "ref": git("rev-parse", "--abbrev-ref", "HEAD"),
            "uncommitted_changes": bool(git("status", "--porcelain", "--untracked-files=no")),
        },
        "built_at": datetime.now(UTC).isoformat(),
        "environment": {"python": platform.python_version(), "platform": platform.platform()},
        "tests": test_results(junit),
        "rules": {"count": len(RULES), "ids": [rule.rule_id for rule in RULES]},
        "schemas": {"scan_report": {"version": SCHEMA_VERSION, "sha256": sha256(schema)}},
        "artifacts": [{"name": p.name, "bytes": p.stat().st_size, "sha256": sha256(p)}
                      for p in artifacts],
        "limitations": LIMITATIONS,
    }


def problems(record: dict[str, Any]) -> list[str]:
    tests, found = record["tests"], []
    if tests["total"] == 0:
        found.append("no tests ran")
    if tests["failures"] or tests["errors"]:
        found.append(f"{tests['failures']} failed, {tests['errors']} errors")
    if not record["artifacts"]:
        found.append("no release artifacts found")
    version = record["project"]["version"]
    for artifact in record["artifacts"]:
        if f"-{version}" not in artifact["name"]:
            found.append(f"artifact {artifact['name']} does not carry version {version}")
    if not record["source"]["commit"]:
        found.append("source commit unknown")
    if record["source"]["uncommitted_changes"]:
        found.append("working tree has uncommitted changes")
    return found


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--dist", type=Path, default=ROOT / "dist")
    parser.add_argument("--junit", type=Path, required=True)
    parser.add_argument("--out", type=Path, default=ROOT / "release-evidence.json")
    args = parser.parse_args(argv)
    record = build_record(args.dist, args.junit)
    args.out.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    found = problems(record)
    for item in found:
        print(f"release_evidence: {item}", file=sys.stderr)
    print(f"Release evidence written to {args.out}")
    return 1 if found else 0


if __name__ == "__main__":
    raise SystemExit(main())
