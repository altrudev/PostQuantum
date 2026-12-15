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
- [x] CI workflow (pytest, ruff, mypy, self-scan) on Python 3.11 to 3.14.
- [x] F6: release evidence record (tests, rules, schema and artifact hashes) plus Sigstore build provenance attestation in the release workflow.
- [x] Tighten report schema (types, enums) and validate reports in CI.
- [x] Report files with unlisted extensions as not scanned.
- [x] Rename CLI and package to `pqdocket` (`pqcheck` is taken on PyPI).
- [x] Enable GitHub private vulnerability reporting (referenced by SECURITY.md).
- [x] Cut first release `v0.1.0`.

## R1 — Interoperability
- [x] CycloneDX CBOM importer (1.6, 1.7) with provenance and unchanged source components.
- [x] CycloneDX 1.7 CBOM exporter for built-in scanner findings, validated against the official schema.
- [x] Normalized inventory schema (versioned, 1.0.0).
- [x] Fixtures: real CBOMkit outputs (Keycloak, Kafka, Flink) and official CycloneDX examples.
- [ ] Fixture from a second scanner's own output (e.g. Keylens or xgrep run on a sample repo).
- [ ] Merge the same asset reported by several tools (R3 evidence graph).
- [ ] Load rules and classifications from `standards/registry.yaml`.

## R2 — Claims and evaluator
- [x] Claims file (JSON, auto-generated) and template registry.
- [x] Evidence requirements for four templates (no classical key establishment, uses ML-KEM, uses PQC signatures, negotiates hybrid ML-KEM).
- [x] `pqdocket check`: automatic claim proposal, evaluation, verdicts and gap lists (schema `verdicts.schema.json`).
- [x] Known-good and known-bad fixtures per template.
- [x] F3: disproof checks (key files, build/deploy files, classical-only TLS groups, pre-standard names).
- [x] F4: next step for every gap.
- [x] F5: plain-English claims (`pqdocket claim "..."`), echoed back.

- [ ] Exclusion presets (e.g. tests, docs) remembered in the claims file.
- [ ] Tell code from comments and string tables to cut lexical noise (or rely on CBOM evidence).

## R3 — Evidence graph
- [ ] Graph node and edge types; observed vs inferred links.
- [ ] Stable finding fingerprints across line movement.
- [ ] Verdict diff between scans and releases.

## R4 — Signed records
- [x] Content-hashed verdict bundle format.
- [x] Detached signature and offline verifier (hybrid Ed25519 + ML-DSA-65, operator's key, OpenSSL 3.5).
- [x] ML-DSA signing (hybrid with Ed25519).
- [ ] Evaluate in-toto/DSSE envelope for interoperability.
- [x] F1: self-verifying offline HTML record (in-page check, CSP-locked, tested in Chromium/Firefox/WebKit).
- [ ] F2: FreeTSA (RFC 3161) and OpenTimestamps stamps in every record.

## R5 — Deployment collectors
- [ ] TLS handshake observer (negotiated group, signature algorithm) with allowlist.
- [ ] SSH key-exchange observer.
- [ ] Certificate metadata collector.

## R6+ — Product surface
- [ ] GitHub Action gating on verdicts.
- [ ] F7: verifiable README badges linked to records.
- [ ] F8: questionnaire answer export linked to records.
- [ ] F9: opt-in public transparency log (R8).
- [ ] Commercial layer (outside this repository).
