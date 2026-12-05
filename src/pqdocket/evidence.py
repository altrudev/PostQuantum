# SPDX-License-Identifier: Apache-2.0
"""Evidence gathering for claims: scan, imported CBOMs, and disproof checks.

Disproof checks look where the lexical scan does not: key files, build and
deploy files, TLS group lists and dependency manifests.
"""
from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from .cbom import CbomError, load_cbom
from .inventory import InventoryRecord, SourceDocument
from .models import Finding, ScanReport
from .scanner import EXTENSIONS, SKIP_DIRS, scan_path

MAX_TEXT_BYTES = 1_000_000
CBOM_NAME = re.compile(r"(cbom|\.cdx|bom)[^/]*\.json$", re.IGNORECASE)
# pqdocket's own outputs repeat crypto names and must never count as evidence.
OWN_OUTPUT = re.compile(r"^(?:pqdocket-.*|pqc-report.*|release-evidence)\.json$", re.IGNORECASE)

# Lexical rules that show classical key establishment for certain, or only possibly
# (RSA and named curves are also used for signatures).
DEFINITE_KE_RULES = {"PQC-KEYEX-002", "PQC-KEYEX-003"}
POSSIBLE_KE_RULES = {"PQC-KEYEX-001", "PQC-EC-001"}
KE_PRIMITIVES = {"key-agree", "kem", "pke"}
KE_FAMILIES = {"RSAES-OAEP", "RSAES-PKCS1", "ECDH", "FFDH", "ECIES", "MQV", "X3DH", "ElGamal"}
SHOR = "vulnerable_to_large_scale_shor"


@dataclass(frozen=True)
class Hit:
    """One piece of evidence: where, what, and whether it is certain."""
    location: str
    detail: str
    certain: bool = True


@dataclass
class Context:
    root: Path
    report: ScanReport
    cbom_sources: list[SourceDocument]
    records: list[InventoryRecord]          # from CBOMs produced by other tools
    cbom_errors: list[str]
    excluded: frozenset[Path] = frozenset()
    uncovered: list[str] = field(default_factory=list)   # possibly-code files nothing read
    non_code: int = 0                                     # docs, images, licences: skipped by design
    _cache: dict[str, list[Hit]] = field(default_factory=dict)

    @property
    def external_cbom(self) -> bool:
        return bool(self.records)

    @property
    def coverage_gaps(self) -> int:
        return self.report.summary.files_skipped + len(self.uncovered)

    def findings(self, rule_ids: set[str]) -> list[Finding]:
        return [f for f in self.report.findings if f.rule_id in rule_ids]

    def cached(self, key: str, fn: Callable[[Path, frozenset[Path]], list[Hit]]) -> list[Hit]:
        if key not in self._cache:
            self._cache[key] = fn(self.root, self.excluded)
        return self._cache[key]


def gather(root: Path, extra_cboms: list[Path], exclude: set[Path],
           exclude_globs: list[str] | None = None) -> Context:
    """Scan `root`, import CBOMs found in it (plus `extra_cboms`), keep both apart.

    `exclude_globs` are patterns relative to `root` (e.g. "tests/**") left out of every check.
    """
    root = root.expanduser().resolve()
    if exclude_globs and root.is_dir():
        exclude = set(exclude) | {p for g in exclude_globs for p in root.glob(g) if p.is_file()}
    found = _discover_cboms(root) if root.is_dir() else []
    sources, records, errors, cbom_paths = [], [], [], []
    for path in [*found, *extra_cboms]:
        try:
            source, recs = load_cbom(path)
        except CbomError as exc:
            if path in extra_cboms:
                raise
            errors.append(str(exc))
            continue
        cbom_paths.append(path.resolve())
        sources.append(source)
        # pqdocket's own CBOMs repeat the lexical scan; only other tools add evidence.
        if not any(t.startswith("pqdocket") for t in source.tools):
            records.extend(recs)
    own = [p for p in _walk(root, frozenset()) if OWN_OUTPUT.match(p.name)] if root.is_dir() else []
    excluded = frozenset({*(p.resolve() for p in [*exclude, *own]), *cbom_paths})
    report = scan_path(root, exclude=excluded)
    uncovered, non_code = _coverage(root, excluded)
    return Context(root, report, sources, records, errors, excluded, uncovered, non_code)


NON_CODE_SUFFIXES = {".md", ".rst", ".txt", ".adoc", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
                     ".webp", ".pdf", ".csv", ".woff", ".woff2", ".ttf", ".otf", ".mp3", ".mp4", ".wav"}
NON_CODE_NAMES = re.compile(r"^(?:LICEN[CS]E|NOTICE|COPYING|AUTHORS|CHANGELOG|CONTRIBUTORS|\.gitignore|"
                            r"\.gitattributes|\.editorconfig)(?:\..*)?$", re.IGNORECASE)


def _coverage(root: Path, excluded: frozenset[Path]) -> tuple[list[str], int]:
    """Files the scan did not read: which ones might hold code nobody looked at."""
    if root.is_file():
        return ([] if root.suffix.lower() in EXTENSIONS else [root.name]), 0
    uncovered, non_code = [], 0
    for p in _walk(root, excluded):
        if p.suffix.lower() in EXTENSIONS:
            continue
        if (MANIFEST.match(p.name) or BUILD_FILE.match(p.name) or p.name in KEY_FILE_NAMES
                or p.suffix.lower() in KEY_FILE_SUFFIXES - {""}):
            continue  # read by the disproof and provider checks
        if p.suffix.lower() in NON_CODE_SUFFIXES or NON_CODE_NAMES.match(p.name):
            non_code += 1
            continue
        uncovered.append(_rel(root, p))
    return sorted(uncovered), non_code


def _walk(root: Path, excluded: frozenset[Path]) -> list[Path]:
    if root.is_file():
        return [root]
    return [p for p in root.rglob("*")
            if p.is_file() and not p.is_symlink() and p.resolve() not in excluded
            and not any(part in SKIP_DIRS for part in p.relative_to(root).parts[:-1])]


def _discover_cboms(root: Path) -> list[Path]:
    """CBOMs in the top folder only, so test fixtures deeper down are not taken as evidence."""
    return sorted(p for p in root.iterdir()
                  if p.is_file() and CBOM_NAME.search(p.name) and not OWN_OUTPUT.match(p.name))


def _read(path: Path, limit: int = MAX_TEXT_BYTES) -> str:
    try:
        if path.stat().st_size > limit:
            return ""
        return path.read_text("utf-8", errors="replace")
    except OSError:
        return ""


def _rel(root: Path, path: Path) -> str:
    return str(path.relative_to(root)) if root.is_dir() else path.name


def _grep(root: Path, files: list[Path], patterns: list[tuple[re.Pattern[str], str, bool]]) -> list[Hit]:
    hits = []
    for path in files:
        for number, line in enumerate(_read(path).splitlines(), 1):
            for pattern, label, certain in patterns:
                if pattern.search(line):
                    hits.append(Hit(f"{_rel(root, path)}:{number}", label, certain))
    return hits


# ---------------------------------------------------------------- disproof checks

KEY_FILE_SUFFIXES = {".pem", ".key", ".crt", ".cer", ".pub", ".asc", ""}
KEY_FILE_NAMES = {"authorized_keys", "known_hosts", "id_rsa", "id_ecdsa", "id_dsa"}
KEY_PATTERNS = [
    (re.compile(r"-----BEGIN (?:X9\.42 )?DH PARAMETERS-----"), "Diffie-Hellman parameters", True),
    (re.compile(r"-----BEGIN RSA (?:PRIVATE|PUBLIC) KEY-----"), "RSA key", False),
    (re.compile(r"-----BEGIN EC (?:PRIVATE KEY|PARAMETERS)-----"), "EC key", False),
    (re.compile(r"-----BEGIN (?:ENCRYPTED )?PRIVATE KEY-----"), "private key (algorithm not shown)", False),
    (re.compile(r"\bssh-rsa AAAA"), "SSH RSA key", False),
    (re.compile(r"\becdsa-sha2-nistp\d+ AAAA"), "SSH ECDSA key", False),
]


def key_material(root: Path, excluded: frozenset[Path]) -> list[Hit]:
    files = [p for p in _walk(root, excluded)
             if p.suffix.lower() in KEY_FILE_SUFFIXES or p.name in KEY_FILE_NAMES]
    return _grep(root, files, KEY_PATTERNS)


BUILD_FILE = re.compile(r"^(?:Dockerfile.*|Containerfile|Makefile|.*\.mk|\.env.*|.*\.service|Procfile|"
                        r".*\.sh|.*\.conf|.*\.ya?ml|Jenkinsfile|Vagrantfile)$", re.IGNORECASE)
BUILD_PATTERNS = [
    (re.compile(r"\bopenssl\s+dhparam\b"), "openssl dhparam (DH parameters)", True),
    (re.compile(r"\bssl_dhparam\b"), "web server DH parameters (ssl_dhparam)", True),
    (re.compile(r"\bssl_ecdh_curve\b"), "web server ECDH curve setting (ssl_ecdh_curve)", True),
    (re.compile(r"\bopenssl\s+ecparam\b"), "openssl ecparam (EC key generation)", False),
    (re.compile(r"\bgenpkey\b.*-algorithm\s+(?:DH|DHX|X25519|X448)\b", re.IGNORECASE), "openssl genpkey DH/X25519", True),
    (re.compile(r"\bopenssl\s+genrsa\b|\bgenpkey\b.*-algorithm\s+RSA\b", re.IGNORECASE), "RSA key generation", False),
    (re.compile(r"\bssh-keygen\b.*-t\s*(?:rsa|ecdsa|dsa)\b", re.IGNORECASE), "ssh-keygen RSA/ECDSA/DSA key", False),
    (re.compile(r"\bopenssl\s+req\b.*-newkey\s+(?:rsa|ec)\b", re.IGNORECASE), "certificate request with RSA/EC key", False),
]


def build_files(root: Path, excluded: frozenset[Path]) -> list[Hit]:
    return _grep(root, [p for p in _walk(root, excluded) if BUILD_FILE.match(p.name)], BUILD_PATTERNS)


GROUP_LINE = re.compile(r"(?i)(groups|curves|ecdh_curve|curvepreferences|supported_groups)")
CLASSICAL_GROUP = re.compile(r"(?i)\b(x25519|x448|p-?256|p-?384|p-?521|secp(?:256|384|521)r1|prime256v1|"
                             r"curvep(?:256|384|521))\b")
HYBRID_GROUP = re.compile(r"(?i)mlkem|kyber")


def fallback_groups(root: Path, excluded: frozenset[Path]) -> list[Hit]:
    """Group lists that offer classical groups without a hybrid ML-KEM group on the same line."""
    hits = []
    for path in _walk(root, excluded):
        if path.suffix.lower() not in {".conf", ".cnf", ".yaml", ".yml", ".toml", ".ini", ".json",
                                       ".go", ".py", ".js", ".ts", ".java", ".rs", ".c", ".h"}:
            continue
        for number, line in enumerate(_read(path).splitlines(), 1):
            if GROUP_LINE.search(line) and CLASSICAL_GROUP.search(line) and not HYBRID_GROUP.search(line):
                hits.append(Hit(f"{_rel(root, path)}:{number}", "classical-only group list", True))
    return hits


MANIFEST = re.compile(r"^(?:requirements.*\.txt|pyproject\.toml|setup\.cfg|Pipfile|package\.json|"
                      r"go\.mod|Cargo\.toml|pom\.xml|build\.gradle(?:\.kts)?|.*\.csproj|Gemfile|"
                      r"composer\.json)$", re.IGNORECASE)
KEM_PROVIDERS = re.compile(r"(?i)(liboqs|oqs-python|\boqs\b|pqcrypto|kyber-py|@noble/post-quantum|"
                           r"\bml-?kem\b|crystals-kyber|pqc_kyber|bcprov|bouncycastle|cloudflare/circl)")
SIG_PROVIDERS = re.compile(r"(?i)(liboqs|oqs-python|\boqs\b|pqcrypto|dilithium-py|@noble/post-quantum|"
                           r"\bml-?dsa\b|\bslh-?dsa\b|bcprov|bouncycastle|cloudflare/circl)")
GO_WITH_MLKEM = re.compile(r"^go\s+1\.(2[4-9]|[3-9]\d)\b", re.MULTILINE)


def _providers(root: Path, excluded: frozenset[Path], pattern: re.Pattern[str]) -> list[Hit]:
    hits = []
    for path in _walk(root, excluded):
        if not MANIFEST.match(path.name):
            continue
        text = _read(path)
        for number, line in enumerate(text.splitlines(), 1):
            match = pattern.search(line)
            if match:
                hits.append(Hit(f"{_rel(root, path)}:{number}", f"dependency {match.group(1)}", False))
        if pattern is KEM_PROVIDERS and path.name == "go.mod" and GO_WITH_MLKEM.search(text):
            hits.append(Hit(_rel(root, path), "Go 1.24+ (standard library crypto/mlkem)", False))
    return hits


def kem_providers(root: Path, excluded: frozenset[Path]) -> list[Hit]:
    return _providers(root, excluded, KEM_PROVIDERS)


def sig_providers(root: Path, excluded: frozenset[Path]) -> list[Hit]:
    return _providers(root, excluded, SIG_PROVIDERS)


# ---------------------------------------------------------------- record helpers

def record_ke(record: InventoryRecord) -> bool | None:
    """True: certainly classical key establishment; False: possibly; None: not KE evidence."""
    if record.quantum_relevance != SHOR or record.asset_type == "certificate":
        return None
    if record.primitive in KE_PRIMITIVES or record.algorithm_family in KE_FAMILIES:
        return True
    if record.primitive in {"signature", "hash", "mac"}:
        return None
    return False


def record_location(record: InventoryRecord) -> str:
    if record.occurrences:
        o = record.occurrences[0]
        return f"{o.location}:{o.line}" if o.line else o.location
    return f"{Path(record.provenance.source_file).name} ({record.name})"
