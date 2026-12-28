# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import hashlib
import re
from pathlib import Path

from . import __version__
from .keymaterial import KeyFact, der_file_facts, iter_lines_outside, pem_facts
from .models import Evidence, Finding, ScanReport, ScanSummary, utc_now
from .rules import rules_for_line

EXTENSIONS = {".py", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts", ".java", ".kt",
              ".go", ".rs", ".c", ".h", ".cpp", ".hpp", ".cs", ".php", ".rb", ".swift", ".yaml",
              ".yml", ".toml", ".json", ".xml", ".properties", ".conf", ".ini", ".tf", ".sh"}
SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", ".pytest_cache",
             "dist", "build", "target", ".mypy_cache", ".ruff_cache"}
MAX_FILE_BYTES = 2_000_000

# Files picked by name or as key material, scanned whatever their extension.
KEY_FILE_SUFFIXES = {".pem", ".key", ".crt", ".cer", ".der", ".pub", ".asc", ".csr", ".p8"}
KEY_FILE_NAMES = {"authorized_keys", "known_hosts", "id_rsa", "id_ecdsa", "id_dsa", "id_ed25519"}
BUILD_FILE = re.compile(r"^(?:Dockerfile.*|Containerfile|Makefile|.*\.mk|\.env.*|.*\.service|Procfile|CMakeLists\.txt|\.gitmodules|.*\.cmake|"
                        r".*\.sh|.*\.conf|.*\.ya?ml|Jenkinsfile|Vagrantfile)$", re.IGNORECASE)
ENV_FILE = re.compile(r"^\.env(?:\..*)?$|.*\.env$", re.IGNORECASE)
ENV_LINE = re.compile(r"^(\s*(?:export\s+)?[A-Za-z_][A-Za-z0-9_.-]*\s*[=:])")


LONG_TEXT = re.compile(r"[A-Za-z0-9+/=]{40,}")  # may be key bytes: never shown
CODING = re.compile(r"coding[:=]\s*([-\w.]+)")
PLAIN_CODINGS = re.compile(r"(?i)(?:utf[-_]?8(?:[-_]sig)?|(?:us[-_]?)?ascii|latin[-_]?1|iso[-_]8859[-_]\d+|"
                           r"(?:cp|windows[-_]?)125\d|koi8[-_][ru]|euc[-_]\w+)$")


def _not_plain_text(content: str) -> bool:
    """Bytes that decode as UTF-8 but mean something else: UTF-16 without a mark, or a declared
    encoding (such as UTF-7) in which letters are written differently."""
    if "\0" in content:
        return True
    declared = CODING.search("\n".join(re.split(r"\r\n|\r|\n", content, maxsplit=2)[:2]))
    return bool(declared and not PLAIN_CODINGS.match(declared.group(1)))


def wanted(path: Path) -> bool:
    """True for files the scanner reads: code and config extensions, key files, build/deploy files."""
    return (path.suffix.lower() in EXTENSIONS or path.suffix.lower() in KEY_FILE_SUFFIXES
            or path.name in KEY_FILE_NAMES or bool(BUILD_FILE.match(path.name)))


def _excerpt(path: Path, line: str) -> str:
    """Line shown as evidence. Values in .env files are hidden: they are often secrets."""
    if ENV_FILE.match(path.name):
        m = ENV_LINE.match(line)
        return (m.group(1).strip() + " <value hidden>") if m else "<.env line hidden>"
    return LONG_TEXT.sub("<long text hidden>", line.strip())[:300]


SCHEMA_VERSION = "1.1.0"


def _candidates(root: Path, exclude: frozenset[Path] = frozenset(), include: frozenset[Path] = frozenset(),
                skip_dirs: frozenset[str] | set[str] = SKIP_DIRS) -> tuple[list[Path], int]:
    """Return files to scan and the number of files left out because of their type."""
    if root.is_file():
        if root.is_symlink() or not wanted(root):
            return [], 1
        return [root], 0
    scan, not_scanned = [], 0
    for p in root.rglob("*"):
        if not p.is_file() or p.is_symlink() or p.resolve() in exclude:
            continue
        # Only folders inside the target are checked, so a checkout at ~/build/app is scanned.
        if any(part in skip_dirs for part in p.relative_to(root).parts[:-1]):
            continue
        if wanted(p) or p.resolve() in include:
            scan.append(p)
        else:
            not_scanned += 1
    return scan, not_scanned


def scan_path(target: str | Path, exclude: frozenset[Path] = frozenset(),
              include: frozenset[Path] = frozenset(),
              skip_dirs: frozenset[str] | set[str] = SKIP_DIRS) -> ScanReport:
    """Scan a folder or file.

    `exclude`: resolved paths left out entirely. `include`: resolved paths scanned whatever their
    extension (e.g. Dockerfile). `skip_dirs`: folder names not descended into.
    """
    root = Path(target).expanduser().resolve()
    if not root.exists():
        raise FileNotFoundError(f"Target does not exist: {root}")
    summary, findings, skipped = ScanSummary(), list[Finding](), list[str]()
    candidates, summary.files_not_scanned = _candidates(
        root, frozenset(p.resolve() for p in exclude), frozenset(p.resolve() for p in include), skip_dirs)
    for path in candidates:
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                summary.files_skipped += 1
                skipped.append(f"{path.relative_to(root) if root.is_dir() else path.name} (larger than 2 MB)")
                continue
            raw = path.read_bytes()
        except OSError:
            summary.files_skipped += 1
            skipped.append(f"{path.relative_to(root) if root.is_dir() else path.name} (not readable)")
            continue
        relative = str(path.relative_to(root)) if root.is_dir() else path.name
        digest = hashlib.sha256(raw).hexdigest()
        # Binary DER certificates and keys are parsed, tried first: their bytes can happen to be valid text.
        facts = der_file_facts(raw) if path.suffix.lower() in KEY_FILE_SUFFIXES else []
        if facts:
            summary.files_scanned += 1
            findings.extend(_key_finding(f, relative, digest) for f in facts)
            continue
        try:
            content = raw.decode("utf-8")
        except UnicodeDecodeError:  # any other binary file is skipped
            content = "\0"
        if _not_plain_text(content):
            summary.files_skipped += 1
            skipped.append(f"{relative} (not plain text)")
            continue
        summary.files_scanned += 1
        facts, covered = pem_facts(content)
        findings.extend(_key_finding(f, relative, digest) for f in facts)
        for number, line in iter_lines_outside(content, covered):
            for rule in rules_for_line(line):
                seed = f"{relative}:{number}:{rule.rule_id}:{digest}"
                fid = hashlib.sha256(seed.encode("utf-8", "backslashreplace")).hexdigest()[:16]
                findings.append(Finding(
                    fid, rule.rule_id, rule.title, rule.category, rule.algorithm_family,
                    rule.quantum_relevance, rule.severity, "low", "detected",
                    rule.rationale + " Lexical match only; runtime use is not established.",
                    Evidence(relative, number, number, _excerpt(path, line), digest),
                    rule.remediation_hint))
    for finding in findings:
        summary.by_severity[finding.severity] = summary.by_severity.get(finding.severity, 0) + 1
    summary.findings = len(findings)
    return ScanReport(SCHEMA_VERSION, {"name": "pqdocket", "version": __version__},
                      utc_now(), str(root), summary, findings, skipped)


def _key_finding(fact: KeyFact, relative: str, digest: str) -> Finding:
    seed = f"{relative}:{fact.line}:{fact.rule_id}:{fact.family}:{digest}"
    fid = hashlib.sha256(seed.encode("utf-8", "backslashreplace")).hexdigest()[:16]
    pqc = fact.relevance != "vulnerable_to_large_scale_shor"
    hint = ("Record where this key or certificate is used and its expiry; this one already uses a "
            "post-quantum algorithm." if pqc else
            "Find who relies on this key or certificate and plan its replacement with ML-DSA/ML-KEM "
            "or a hybrid; long-lived roots and keys come first.")
    return Finding(fid, fact.rule_id, fact.title, fact.category, fact.family, fact.relevance,
                   "info" if pqc else "high", "high", "detected",
                   "Read from the key or certificate structure, not a text match. Presence in the "
                   "repository does not show where it is deployed.",
                   Evidence(relative, fact.line, fact.line, fact.excerpt, digest), hint)
