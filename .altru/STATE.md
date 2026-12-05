# STATE - PostQuantum (pqcheck)
Updated: 2026-12-05

## Now
R1 done on branch altru/r1-cbom (CBOM import 1.6/1.7, export 1.7, inventory schema), version 0.2.0 pending merge and tag. 86 tests.

## Last session
- Chose open-core licensing; added LICENSE, NOTICE, LICENSING.md; removed LICENSE-DECISION.md.
- Fixed false "clean" report for repos under build/dist/target/venv folders.
- PQC signatures (ML-DSA, SLH-DSA, FN-DSA) no longer flagged as classical DSA.
- Added hybrid ML-KEM, Kyber/Dilithium, JWT, finite-field DH, curve and FN-DSA rules.
- Oversized files now counted as skipped.

## Next
1. Merge R1 PR, tag v0.2.0.
2. R2: claim templates, evidence requirement profiles, evaluator with disproof checks (F3), next steps (F4), plain-English claims (F5).

## Gotchas
- Open question for Val: keep GitHub Actions (CI + release attestation) or switch to local scripts (his earlier preference elsewhere).
- Sandbox can't reach raw.githubusercontent.com; fetch external files on the VPS and push them as a branch.
- VPS gh is 2.46 (no `gh attestation`); verify releases with a newer gh or the attestations REST API.
- Workflow files may need pushing from the VPS (token with `workflow` scope).
- Release evidence fails on a dirty tree, failed tests, or a tag/version mismatch by design.
- Direction changed 2026-12-05: assurance layer, not a scanner. Read docs/PRODUCT_SPEC.md and docs/ROADMAP.md first.
- Renamed to `pqdocket` (module src/pqdocket). `pqcheck` and `shorline` are taken on PyPI by other PQC scanners.
- Repo About/settings: chat sandbox proxy blocks settings writes; use gh on the VPS (signed in as altrudev).
- Private vulnerability reporting is off, but SECURITY.md refers to it.
- Rules are hardcoded in rules.py; standards/registry.yaml is not loaded by code yet.
- Files with unlisted extensions (Dockerfile, .pem, .env) are not scanned or counted.
