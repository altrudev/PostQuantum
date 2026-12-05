# R1 — CycloneDX CBOM import and export
Date: 2026-12-05   Size: Normal   Status: done

## Goal
Read CBOMs from other tools into one normalized inventory with provenance, and write pqdocket's own findings as a valid CycloneDX 1.7 CBOM.

## What the user sees
- `pqdocket import tool-output.cbom.json [more.json ...] [--output inventory.json]`: an inventory listing every cryptographic asset with its quantum relevance, where it was found, and which tool and file it came from. Assets pqdocket cannot classify are shown as `unknown`, never dropped.
- `pqdocket scan PATH --format cbom [--output out.cdx.json]`: the scan as a CycloneDX 1.7 CBOM other tools can read.
- `pqdocket import` also accepts pqdocket's own CBOM, so scan -> CBOM -> import round-trips.

## Constraints
- Standard library only at runtime; `jsonschema` only in tests.
- Versions checked 2026-12-05: CycloneDX 1.7 schema (algorithmFamily and ellipticCurve enums in cryptography-defs.schema.json; `curve` deprecated), 1.6 still accepted.
- Every record keeps the original component unchanged (`source_component`), so nothing pqdocket does not interpret is lost.
- Deterministic export for the same scan (serial number and bom-refs derived from content).
- Lexical findings exported with `primitive: unknown` unless the rule implies one, and `pqdocket:confidence=low`; never claim more than the scan knows.

## Acceptance checks
- [x] Imports all 3 CBOMkit outputs and all 5 CycloneDX examples without error; record count equals cryptographic-asset count.
- [x] Each record has provenance: source file sha256, spec version, tool (or `unknown`), bom-ref, occurrences.
- [x] Classification uses algorithmFamily first, then the lexical rules on name and parameter set; ML-KEM/ML-DSA/SLH-DSA are never classed as quantum-vulnerable; unclassifiable assets are `unknown`.
- [x] Exported CBOM validates against the official CycloneDX 1.7 schema offline.
- [x] Round trip: scan -> CBOM -> import keeps every finding's path, line and family.
- [x] Inventory validates against `schemas/inventory.schema.json`.
- [x] Malformed input (not JSON, not CycloneDX, wrong types) fails with a clear message, not a traceback.
- [x] pytest, ruff, mypy clean.

## Out of scope
- XML or protobuf CycloneDX; SPDX.
- Merging duplicate assets across tools (R3 evidence graph).
- Claims and verdicts (R2).
- Running other scanners.
