# Initial backlog

## P0 — Foundation
- [x] Package/CLI skeleton.
- [x] Initial RSA, ECDH, ECDSA, EdDSA, DSA, ML-KEM, ML-DSA, SLH-DSA, AES, SHA indicators.
- [x] Line-level evidence and file hash.
- [x] JSON report and schema.
- [x] Initial unit tests.
- [x] Run tests/lint in target environment.
- [x] Choose license (Apache-2.0 code, CC BY 4.0 docs/registry).
- [x] Fix skip-dir check to use paths inside the target only.
- [x] Stop flagging ML-DSA/SLH-DSA/FN-DSA as classical DSA.
- [x] Add hybrid, pre-standard PQC, JWT, finite-field DH and curve indicators.
- [ ] Add CI workflow (tests, ruff, mypy).
- [ ] Load rules from `standards/registry.yaml` instead of hardcoding.
- [ ] Validate report against JSON Schema in CI.
- [ ] Review symlink behavior and extension coverage.

## P1 — Inventory
- [ ] Curated fixtures per language/API.
- [ ] Parser-aware comment/string suppression.
- [ ] Tree-sitter adapters.
- [ ] Package and lockfile parsers.
- [ ] CycloneDX and SPDX import.
- [ ] Suppression file with reason and expiry.
- [ ] SARIF output.

## P1 — Evidence graph
- [ ] Versioned inventory schema.
- [ ] Graph node/edge types.
- [ ] Correlation confidence.
- [ ] Stable finding fingerprints across line movement.
- [ ] Scan comparison/regression detection.

## P2 — Protocols and PQC verification
- [ ] TLS/SSH inventory and certificate metadata.
- [ ] Explicit endpoint allowlist.
- [ ] Provider capability matrix.
- [ ] ML-KEM, ML-DSA, SLH-DSA adapters and test vectors.
- [ ] Interoperability and key lifecycle checks.

## P2 — Product surface
- [ ] GitHub Action and policy configuration.
- [ ] HTML/PDF report.
- [ ] Dashboard.
- [ ] Enterprise self-hosted deployment.
