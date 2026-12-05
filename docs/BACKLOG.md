# Backlog

## R0 — Foundation
- [x] Package/CLI skeleton.
- [x] Lexical indicators: RSA, ECDH, DH, ECDSA, EdDSA, DSA, EC curves, ML-KEM, hybrid ML-KEM, Kyber, ML-DSA, Dilithium, SLH-DSA, FN-DSA, AES, SHA.
- [x] Line-level evidence and file hash.
- [x] JSON report and schema.
- [x] Unit tests, including false-positive cases.
- [x] Run tests/lint in target environment.
- [x] Choose license (Apache-2.0 code, CC BY 4.0 docs/registry).
- [x] Skip-folder check limited to paths inside the target.
- [ ] CI workflow (pytest, ruff, mypy).
- [ ] Tighten report schema (types, enums) and validate reports in CI.
- [ ] Report files with unlisted extensions as not scanned.
- [ ] Rename CLI (`pqcheck` is taken on PyPI).

## R1 — Interoperability
- [ ] CycloneDX CBOM importer with provenance.
- [ ] CycloneDX CBOM exporter for built-in scanner findings.
- [ ] Normalized inventory schema (versioned).
- [ ] Fixtures: CBOMs from at least two external tools.
- [ ] Load rules and classifications from `standards/registry.yaml`.

## R2 — Claims and evaluator
- [ ] Claim file format (YAML) and template registry.
- [ ] Evidence requirement profiles for the first three templates.
- [ ] Evaluator producing verdicts and gap lists.
- [ ] Known-good and known-bad fixtures per template.

## R3 — Evidence graph
- [ ] Graph node and edge types; observed vs inferred links.
- [ ] Stable finding fingerprints across line movement.
- [ ] Verdict diff between scans and releases.

## R4 — Signed records
- [ ] Content-hashed verdict bundle format.
- [ ] Detached signature and offline verifier.
- [ ] Evaluate in-toto/DSSE and ML-DSA signing.

## R5 — Deployment collectors
- [ ] TLS handshake observer (negotiated group, signature algorithm) with allowlist.
- [ ] SSH key-exchange observer.
- [ ] Certificate metadata collector.

## R6+ — Product surface
- [ ] GitHub Action gating on verdicts.
- [ ] HTML report of verdicts and gaps.
- [ ] Commercial layer (outside this repository).
