# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from typing import Any


@dataclass(frozen=True)
class Evidence:
    path: str
    line_start: int
    line_end: int
    excerpt: str
    sha256: str

@dataclass(frozen=True)
class Finding:
    finding_id: str
    rule_id: str
    title: str
    category: str
    algorithm_family: str
    quantum_relevance: str
    severity: str
    confidence: str
    status: str
    rationale: str
    evidence: Evidence
    remediation_hint: str

@dataclass
class ScanSummary:
    files_scanned: int = 0
    files_skipped: int = 0
    files_not_scanned: int = 0
    findings: int = 0
    by_severity: dict[str, int] = field(default_factory=dict)

@dataclass
class ScanReport:
    schema_version: str
    scanner: dict[str, str]
    generated_at: str
    target: str
    summary: ScanSummary
    findings: list[Finding]
    skipped: list[str] = field(default_factory=list)  # names, for pqdocket check; not part of the report format

    def to_dict(self) -> dict[str, Any]:
        out = asdict(self)
        del out["skipped"]
        return out

def utc_now() -> str:
    return datetime.now(UTC).isoformat()
