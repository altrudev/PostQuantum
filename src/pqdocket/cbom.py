# SPDX-License-Identifier: Apache-2.0
"""CycloneDX CBOM import (1.6, 1.7) and export (1.7). Standard library only."""
from __future__ import annotations

import hashlib
import json
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from . import __version__
from .classify import RELEVANCE_VALUES, SHOR, UNKNOWN, classify, worst
from .inventory import (
    INVENTORY_SCHEMA_VERSION,
    Inventory,
    InventoryRecord,
    Occurrence,
    Provenance,
    SourceDocument,
)
from .models import Finding, ScanReport, utc_now

SUPPORTED_SPECS = ("1.6", "1.7")
CRYPTO_TYPES = ("cryptographic-asset", "crypto-asset")  # crypto-asset: IBM CBOM 1.4 draft
MAX_CBOM_BYTES = 50_000_000
PQD = "pqdocket:"


class CbomError(ValueError):
    """Input is not a CycloneDX CBOM pqdocket can read."""


# ---------------------------------------------------------------- import

def load_cbom(path: str | Path) -> tuple[SourceDocument, list[InventoryRecord]]:
    p = Path(path)
    try:
        if p.stat().st_size > MAX_CBOM_BYTES:
            raise CbomError(f"{p}: larger than {MAX_CBOM_BYTES // 1_000_000} MB")
        raw = p.read_bytes()
    except OSError as exc:
        raise CbomError(f"{p}: cannot read file ({exc.strerror or exc})") from exc
    try:
        doc = json.loads(raw)
    except (ValueError, RecursionError) as exc:
        raise CbomError(f"{p}: not valid JSON ({exc})") from exc
    if not isinstance(doc, dict) or doc.get("bomFormat") != "CycloneDX":
        raise CbomError(f"{p}: not a CycloneDX document (bomFormat must be \"CycloneDX\")")
    spec = str(doc.get("specVersion", ""))
    if spec not in SUPPORTED_SPECS:
        raise CbomError(f"{p}: CycloneDX {spec or '?'} not supported "
                        f"(supported: {', '.join(SUPPORTED_SPECS)})")
    components = doc.get("components", [])
    if not isinstance(components, list):
        raise CbomError(f"{p}: \"components\" must be a list")
    try:
        return _read(p, raw, doc, spec, components)
    except MalformedError as exc:
        raise CbomError(f"{p}: {exc}") from exc


def _read(p: Path, raw: bytes, doc: dict[str, Any], spec: str,
          components: list[Any]) -> tuple[SourceDocument, list[InventoryRecord]]:
    digest = hashlib.sha256(raw).hexdigest()
    serial = doc.get("serialNumber") if isinstance(doc.get("serialNumber"), str) else None
    tools = _tools(doc.get("metadata"))
    all_components = list(_walk(components))
    crypto = [c for c in all_components if c.get("type") in CRYPTO_TYPES]
    by_ref = {c["bom-ref"]: c for c in crypto if isinstance(c.get("bom-ref"), str)}
    links = _dependency_links(doc.get("dependencies"))

    source = SourceDocument(str(p), digest, f"CycloneDX {spec}", serial, tools,
                            len(all_components), len(crypto))
    records = [_record(c, i, source, by_ref, links) for i, c in enumerate(crypto)]
    return source, records


def import_cboms(paths: list[str | Path]) -> Inventory:
    sources, records = [], []
    for path in paths:
        source, found = load_cbom(path)
        sources.append(source)
        records.extend(found)
    return Inventory(INVENTORY_SCHEMA_VERSION, {"name": "pqdocket", "version": __version__},
                     utc_now(), sources, records)


class MalformedError(ValueError):
    """A part of the document has the wrong type. Refused, not skipped: a skipped part would be missed."""


def _list(value: Any, what: str) -> list[Any]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise MalformedError(f"\"{what}\" must be a list")
    return value


def _walk(components: list[Any], depth: int = 0) -> Iterator[dict[str, Any]]:
    if depth > 100:
        raise MalformedError("components are nested more than 100 deep")
    for c in components:
        if isinstance(c, dict):
            yield c
            nested = c.get("components")
            if isinstance(nested, list):
                yield from _walk(nested, depth + 1)


def _tools(metadata: Any) -> tuple[str, ...]:
    if not isinstance(metadata, dict):
        return ()
    tools = metadata.get("tools")
    items: list[Any] = []
    if isinstance(tools, dict):  # CycloneDX 1.5+
        items = _list(tools.get("components"), "tools.components") + _list(tools.get("services"), "tools.services")
    elif isinstance(tools, list):  # legacy form
        items = tools
    out = []
    for t in items:
        if isinstance(t, dict) and t.get("name"):
            out.append(f"{t['name']} {t.get('version', '')}".strip())
    return tuple(out)


def _dependency_links(dependencies: Any) -> dict[str, list[str]]:
    """bom-ref -> refs it depends on or provides (CBOMkit links keys to algorithms this way)."""
    links: dict[str, list[str]] = {}
    for dep in dependencies if isinstance(dependencies, list) else []:
        if isinstance(dep, dict) and isinstance(dep.get("ref"), str):
            targets = [r for key in ("dependsOn", "provides") for r in _list(dep.get(key), key)
                       if isinstance(r, str)]
            links.setdefault(dep["ref"], []).extend(targets)
    return links


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _str(value: Any) -> str | None:
    return value if isinstance(value, str) and value else None


def _record(c: dict[str, Any], index: int, source: SourceDocument,
            by_ref: dict[str, dict[str, Any]], links: dict[str, list[str]]) -> InventoryRecord:
    cp = _dict(c.get("cryptoProperties"))
    asset_type = _str(cp.get("assetType")) or "unknown"
    name = _str(c.get("name")) or "(unnamed)"
    ap = _dict(cp.get("algorithmProperties"))
    family, primitive = _str(ap.get("algorithmFamily")), _str(ap.get("primitive"))
    parameter_set = _str(ap.get("parameterSetIdentifier"))
    curve = _str(ap.get("ellipticCurve")) or _str(ap.get("curve"))
    refs = _related_refs(cp)
    for ref in links.get(_str(c.get("bom-ref")) or "", []):
        if ref not in refs:
            refs.append(ref)

    if asset_type == "algorithm" or not refs:
        relevance, basis = classify(family, name, parameter_set, primitive)
    else:
        found = [_classify_component(by_ref[r]) for r in refs if r in by_ref]
        relevance = worst(found)
        basis = (f"derived from {len(found)} referenced asset(s)" if found
                 else "referenced assets not in this CBOM")
        if relevance == UNKNOWN:  # fall back to the asset's own name, e.g. "RSA-2048" key
            relevance, basis = classify(None, name, parameter_set)
    # pqdocket's own label: read only from a CBOM pqdocket wrote, and never to clear a classical family.
    own = _pqdocket_relevance(c) if source.tools and all(t.split()[0] == "pqdocket" for t in source.tools) else None
    if own and (own == SHOR or not (family and relevance == SHOR)):
        relevance, basis = own, "pqdocket:quantum_relevance property"

    seed = f"{source.sha256}:{_str(c.get('bom-ref')) or index}"
    return InventoryRecord(
        record_id=hashlib.sha256(seed.encode()).hexdigest()[:16],
        asset_type=asset_type, name=name, algorithm_family=family, primitive=primitive,
        parameter_set=parameter_set, curve=curve, quantum_relevance=relevance,
        classification_basis=basis, related_refs=tuple(refs),
        occurrences=_occurrences(c),
        provenance=Provenance("imported", source.path, source.sha256, source.source_format,
                              source.serial_number, source.tools, _str(c.get("bom-ref"))),
        source_component=c)


def _classify_component(c: dict[str, Any]) -> str:
    cp = _dict(c.get("cryptoProperties"))
    ap = _dict(cp.get("algorithmProperties"))
    return classify(_str(ap.get("algorithmFamily")), _str(c.get("name")) or "",
                    _str(ap.get("parameterSetIdentifier")), _str(ap.get("primitive")))[0]


def _pqdocket_relevance(c: dict[str, Any]) -> str | None:
    for prop in _list(c.get("properties"), "properties"):
        if (isinstance(prop, dict) and prop.get("name") == f"{PQD}quantum_relevance"
                and _str(prop.get("value")) in RELEVANCE_VALUES):
            return str(prop["value"])
    return None


def _related_refs(cp: dict[str, Any]) -> list[str]:
    refs: list[str] = []

    def add(value: Any) -> None:
        if isinstance(value, str) and value not in refs:
            refs.append(value)

    for key in ("certificateProperties", "relatedCryptoMaterialProperties", "protocolProperties"):
        sub = cp.get(key)
        if not isinstance(sub, dict):
            continue
        for ref_key in ("signatureAlgorithmRef", "subjectPublicKeyRef", "algorithmRef"):
            add(sub.get(ref_key))
        secured = sub.get("securedBy")
        if isinstance(secured, dict):
            add(secured.get("algorithmRef"))
        for suite in _list(sub.get("cipherSuites"), "cipherSuites"):
            if isinstance(suite, dict):
                for ref in _list(suite.get("algorithms"), "algorithms"):
                    add(ref)
        for ref in _list(sub.get("cryptoRefArray"), "cryptoRefArray"):
            add(ref)
        for item in _list(sub.get("relatedCryptographicAssets"), "relatedCryptographicAssets"):
            if isinstance(item, dict):
                add(item.get("ref"))
    return refs


def _occurrences(c: dict[str, Any]) -> tuple[Occurrence, ...]:
    evidence = c.get("evidence")
    if not isinstance(evidence, dict):
        return ()
    out = []
    for o in _list(evidence.get("occurrences"), "occurrences"):
        if isinstance(o, dict) and _str(o.get("location")):
            out.append(Occurrence(
                location=o["location"],
                line=o["line"] if isinstance(o.get("line"), int) else None,
                offset=o["offset"] if isinstance(o.get("offset"), int) else None,
                symbol=_str(o.get("symbol")),
                additional_context=_str(o.get("additionalContext"))))
    return tuple(out)


# ---------------------------------------------------------------- export

# pqdocket rule family -> CycloneDX 1.7 algorithmFamily, only where the mapping is exact.
_FAMILY_TO_CDX = {"ECDSA": "ECDSA", "ECDH": "ECDH", "DH": "FFDH", "EdDSA": "EdDSA", "DSA": "DSA",
                  "ML-KEM": "ML-KEM", "ML-DSA": "ML-DSA", "SLH-DSA": "SLH-DSA",
                  "FN-DSA": "Falcon", "AES": "AES"}
_CATEGORY_TO_PRIMITIVE = {"key_encapsulation": "kem", "signature": "signature",
                          "key_establishment": "key-agree", "symmetric_encryption": "block-cipher",
                          "hash": "hash"}


def report_to_cbom(report: ScanReport) -> dict[str, Any]:
    """Export a scan as a CycloneDX 1.7 CBOM: one component per rule, one occurrence per finding."""
    groups: dict[str, list[Finding]] = {}
    for finding in report.findings:
        groups.setdefault(finding.rule_id, []).append(finding)

    components = []
    for rule_id in sorted(groups):
        findings, first = groups[rule_id], groups[rule_id][0]
        algorithm: dict[str, Any] = {
            "primitive": _CATEGORY_TO_PRIMITIVE.get(first.category, "unknown")}
        if first.algorithm_family in _FAMILY_TO_CDX:
            algorithm["algorithmFamily"] = _FAMILY_TO_CDX[first.algorithm_family]
        components.append({
            "type": "cryptographic-asset",
            "bom-ref": f"{PQD}{rule_id}",
            "name": first.algorithm_family,
            "description": first.title + ". Lexical match only; runtime use is not established.",
            "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": algorithm},
            "evidence": {"occurrences": [
                {"location": f.evidence.path, "line": f.evidence.line_start,
                 "additionalContext": f"{f.rule_id}: {f.evidence.excerpt}"}
                for f in sorted(findings, key=lambda f: (f.evidence.path, f.evidence.line_start))
            ]},
            "properties": [
                {"name": f"{PQD}rule_id", "value": rule_id},
                {"name": f"{PQD}quantum_relevance", "value": first.quantum_relevance},
                {"name": f"{PQD}severity", "value": first.severity},
                {"name": f"{PQD}confidence", "value": first.confidence},
                {"name": f"{PQD}method", "value": "lexical"},
            ],
        })

    target_name = Path(report.target).name or report.target
    canonical = json.dumps([target_name, components], sort_keys=True).encode()
    serial = uuid.uuid5(uuid.NAMESPACE_URL, "pqdocket:" + hashlib.sha256(canonical).hexdigest())
    s = report.summary
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "serialNumber": f"urn:uuid:{serial}",
        "version": 1,
        "metadata": {
            "timestamp": report.generated_at,
            "tools": {"components": [{"type": "application", "name": "pqdocket",
                                      "version": report.scanner.get("version", __version__)}]},
            "component": {"type": "application", "bom-ref": f"{PQD}target", "name": target_name},
            "properties": [
                {"name": f"{PQD}files_scanned", "value": str(s.files_scanned)},
                {"name": f"{PQD}files_skipped", "value": str(s.files_skipped)},
                {"name": f"{PQD}files_not_scanned", "value": str(s.files_not_scanned)},
                {"name": f"{PQD}scan_schema_version", "value": report.schema_version},
            ],
        },
        "components": components,
    }
