# STATE - PostQuantum (pqcheck)
Updated: 2026-12-05

## Now
R0 complete. v0.1.0 released 2026-12-05 with release-evidence.json and SLSA provenance attestations for all three assets. Private vulnerability reporting on.

## Last session
- Chose open-core licensing; added LICENSE, NOTICE, LICENSING.md; removed LICENSE-DECISION.md.
- Fixed false "clean" report for repos under build/dist/target/venv folders.
- PQC signatures (ML-DSA, SLH-DSA, FN-DSA) no longer flagged as classical DSA.
- Added hybrid ML-KEM, Kyber/Dilithium, JWT, finite-field DH, curve and FN-DSA rules.
- Oversized files now counted as skipped.

## Next
1. R1: CycloneDX CBOM import/export (see docs/ROADMAP.md, docs/BACKLOG.md).

## Gotchas
- VPS gh is 2.46 (no `gh attestation`); verify releases with a newer gh or the attestations REST API.
- Workflow files may need pushing from the VPS (token with `workflow` scope).
- Release evidence fails on a dirty tree, failed tests, or a tag/version mismatch by design.
- Direction changed 2026-12-05: assurance layer, not a scanner. Read docs/PRODUCT_SPEC.md and docs/ROADMAP.md first.
- Renamed to `pqdocket` (module src/pqdocket). `pqcheck` and `shorline` are taken on PyPI by other PQC scanners.
- Repo About/settings: chat sandbox proxy blocks settings writes; use gh on the VPS (signed in as altrudev).
- Private vulnerability reporting is off, but SECURITY.md refers to it.
- Rules are hardcoded in rules.py; standards/registry.yaml is not loaded by code yet.
- Files with unlisted extensions (Dockerfile, .pem, .env) are not scanned or counted.
