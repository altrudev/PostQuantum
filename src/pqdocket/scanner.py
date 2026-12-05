# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import hashlib
from pathlib import Path

from . import __version__
from .models import Evidence, Finding, ScanReport, ScanSummary, utc_now
from .rules import rules_for_line

EXTENSIONS = {".py", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts", ".java", ".kt",
              ".go", ".rs", ".c", ".h", ".cpp", ".hpp", ".cs", ".php", ".rb", ".swift", ".yaml",
              ".yml", ".toml", ".json", ".xml", ".properties", ".conf", ".ini", ".tf", ".sh"}
SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", ".pytest_cache",
             "dist", "build", "target", ".mypy_cache", ".ruff_cache"}
MAX_FILE_BYTES = 2_000_000


def _candidates(root: Path) -> list[Path]:
    if root.is_file():
        return [root] if not root.is_symlink() and root.suffix.lower() in EXTENSIONS else []
    # Only folders inside the target are checked, so a checkout at ~/build/app is still scanned.
    return [
        p for p in root.rglob("*") if p.is_file() and not p.is_symlink()
        and not any(part in SKIP_DIRS for part in p.relative_to(root).parts[:-1])
        and p.suffix.lower() in EXTENSIONS
    ]


def scan_path(target: str | Path) -> ScanReport:
    root = Path(target).expanduser().resolve()
    if not root.exists():
        raise FileNotFoundError(f"Target does not exist: {root}")
    summary, findings = ScanSummary(), []
    for path in _candidates(root):
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                summary.files_skipped += 1
                continue
            raw = path.read_bytes()
            content = raw.decode("utf-8")
        except (OSError, UnicodeDecodeError):
            summary.files_skipped += 1
            continue
        summary.files_scanned += 1
        relative = str(path.relative_to(root)) if root.is_dir() else path.name
        digest = hashlib.sha256(raw).hexdigest()
        for number, line in enumerate(content.splitlines(), 1):
            for rule in rules_for_line(line):
                seed = f"{relative}:{number}:{rule.rule_id}:{digest}"
                fid = hashlib.sha256(seed.encode()).hexdigest()[:16]
                findings.append(Finding(
                    fid, rule.rule_id, rule.title, rule.category, rule.algorithm_family,
                    rule.quantum_relevance, rule.severity, "low", "detected",
                    rule.rationale + " Lexical match only; runtime use is not established.",
                    Evidence(relative, number, number, line.strip()[:300], digest),
                    rule.remediation_hint))
    for finding in findings:
        summary.by_severity[finding.severity] = summary.by_severity.get(finding.severity, 0) + 1
    summary.findings = len(findings)
    return ScanReport("1.0.0", {"name": "pqdocket", "version": __version__},
                      utc_now(), str(root), summary, findings)
