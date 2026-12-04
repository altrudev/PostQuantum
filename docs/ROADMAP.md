# Roadmap and release gates

## R0 — Foundation (scaffold)
Package/CLI, initial lexical rules, JSON report/schema, docs, tests, CI. Exit: clean install, tests/lint/schema pass, limitations explicit.

## R1 — Reliable inventory
Language-aware Python/JS/Go/Java/Rust/C# adapters; comment/string awareness; lockfiles and SBOM; suppressions; SARIF. Exit: precision/recall measured per language/rule and coverage disclosed.

## R2 — Correlation and evidence graph
Provider resolution, operation correlation, call paths, graph serialization, finding deduplication, scan diffs. Exit: capability never conflated with actual use.

## R3 — PQC implementation assurance
ML-KEM/ML-DSA/SLH-DSA provider adapters, parameter sets, test vectors, interoperability, key lifecycle. Exit: known-good/bad fixtures and explicit provider/version matrix.

## R4 — Protocol/infrastructure
TLS, SSH, certificates, VPN, firmware and update signing. Exit: target authorization, bounded probes, scope disclosed.

## R5 — CI/governance
GitHub Action, PR annotations, policy-as-code, baselines, signed attestations. Exit: least privilege; advisory mode proven before blocking.

## R6 — Enterprise
Multi-repo inventory, ownership, migration plans, evidence retention, self-hosted deployment. Exit: security/privacy review, access-control and backup/restore tests.

Every release records commit, tests, coverage, limitations, dependency/security review, schema version, and artifact hashes.
