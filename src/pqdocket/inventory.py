# SPDX-License-Identifier: Apache-2.0
"""Normalized inventory: cryptographic assets from any source, with provenance."""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from typing import Any

INVENTORY_SCHEMA_VERSION = "1.0.0"


@dataclass(frozen=True)
class Occurrence:
    location: str
    line: int | None = None
    offset: int | None = None
    symbol: str | None = None
    additional_context: str | None = None


@dataclass(frozen=True)
class Provenance:
    method: str            # "imported" (from a CBOM) or "lexical" (pqdocket's own scan)
    source_file: str
    source_sha256: str
    source_format: str     # e.g. "CycloneDX 1.7"
    serial_number: str | None
    tools: tuple[str, ...]  # "name version" of the tools that produced the source
    bom_ref: str | None


@dataclass(frozen=True)
class InventoryRecord:
    record_id: str
    asset_type: str        # algorithm | protocol | certificate | related-crypto-material | unknown
    name: str
    algorithm_family: str | None
    primitive: str | None
    parameter_set: str | None
    curve: str | None
    quantum_relevance: str
    classification_basis: str
    related_refs: tuple[str, ...]
    occurrences: tuple[Occurrence, ...]
    provenance: Provenance
    source_component: dict[str, Any]  # original component, unchanged


@dataclass(frozen=True)
class SourceDocument:
    path: str
    sha256: str
    source_format: str
    serial_number: str | None
    tools: tuple[str, ...]
    components_total: int
    crypto_assets: int


@dataclass
class Inventory:
    schema_version: str
    generator: dict[str, str]
    generated_at: str
    sources: list[SourceDocument]
    records: list[InventoryRecord]
    summary: dict[str, Any] = field(default_factory=dict)

    def summarize(self) -> None:
        def count(key: str) -> dict[str, int]:
            out: dict[str, int] = {}
            for record in self.records:
                value = getattr(record, key)
                out[value] = out.get(value, 0) + 1
            return dict(sorted(out.items()))
        by_relevance = count("quantum_relevance")
        self.summary = {
            "records": len(self.records),
            "unknown": by_relevance.get("unknown", 0),
            "by_quantum_relevance": by_relevance,
            "by_asset_type": count("asset_type"),
        }

    def to_dict(self) -> dict[str, Any]:
        self.summarize()
        # Round-trip through JSON so tuples become lists, exactly as written to disk.
        result: dict[str, Any] = json.loads(json.dumps(asdict(self)))
        return result
