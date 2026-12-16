# TASKS - PostQuantum

## R0 finish
- [x] License files and LICENSING.md - check: LICENSE md5 matches canonical Apache-2.0
- [x] Skip-dir, PQC-as-DSA and missed-signal fixes - check: pytest
- [x] CI workflow - check: green run on a PR
- [x] Schema validation of reports in CI
- [x] Release evidence record (F6) - check: tests/test_release_evidence.py
- [x] Tag v0.1.0 (released 2026-12-05)
- [x] Enable GitHub private vulnerability reporting

## Repositioning
- [x] Rewrite spec, roadmap, backlog, architecture around assurance layer
- [x] Choose new CLI/product name and rename package (pqdocket)
- [x] Add signature features F1-F9 to roadmap

## R1 CBOM interop  (specs/r1-cbom.md)
- [x] Classifier, importer, exporter, inventory schema - check: tests/test_cbom.py
- [x] Real fixtures (CBOMkit, CycloneDX examples) - check: tests/fixtures/cbom/README.md
- [x] Tag v0.2.1 (v0.2.0 superseded)

## R2 automatic check  (specs/r2-check.md)
- [x] Evidence gathering + disproof checks - check: tests/test_check.py
- [x] Claims file, plain-English claims, CLI - check: tests/test_check.py
- [x] Independent review (11 findings, all fixed with tests)
- [x] Merge, tag v0.3.0

## Coverage + local CI (0.4.0)
- [x] Parse certificates, keys, SSH keys (stdlib) - check: tests/test_keymaterial.py
- [x] Scan build/deploy files, key-generation rules, hide .env values - check: tests/test_keymaterial.py
- [x] Replace GitHub Actions with scripts/check.sh and scripts/release.sh - check: scripts/check.sh
- [x] SECURITY.md: private vulnerability reporting link
- [ ] Publish v0.4.0 (scripts/release.sh --publish) - waiting for Val

## R4 signed records  (specs/r4-signed-records.md)
- [x] Val picks signing approach - A (hybrid Ed25519 + ML-DSA-65)
- [x] Canonical bundle + hash, keygen, sign/verify via openssl - check: tests/test_record.py
- [x] Self-verifying offline HTML record - check: scripts/browser_check.py (3 engines)
- [x] Tamper tests, OpenSSL-only recipe test
- [x] Independent review: 2 HIGH, 5 MEDIUM, LOWs - all fixed with tests
- [x] Reviewer re-check: earlier findings fixed; 1 new MEDIUM + LOWs fixed
- [x] FreeTSA + OpenTimestamps stamps (--stamp, pqdocket stamp, verify --online) - check: tests/test_stamps.py, browser_check
- [x] Independent review of stamps: 1 HIGH, 5 MEDIUM, LOWs fixed
- [x] Reviewer re-check and final pass: all findings fixed
- [ ] Sign releases with the same scheme in scripts/release.sh

## Backlog
- Use structural key/cert findings in `pqdocket check`
- Load rules from standards/registry.yaml
- Stable finding fingerprints across edits
