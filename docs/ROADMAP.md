# Roadmap and release gates

Direction: PostQuantum is the assurance layer, not another scanner. Discovery is imported wherever possible; effort goes into claims, evidence, and verdicts.

## R0 — Foundation
Package and CLI, lexical scanner, JSON report and schema, licensing, docs, tests, CI. Exit: clean install; tests, lint, and schema validation pass in CI; limitations explicit.

## R1 — Inventory interoperability
CycloneDX CBOM (1.6+) import and export; normalized inventory schema; provenance per record (source tool, version, method). Built-in scanner findings exported as CBOM. Exit: round-trips CBOMs from at least two external open-source tools without losing fields; unknown fields preserved.

## R2 — Claims and assurance evaluator
Claim templates and evidence requirement profiles; verdict states; gap reports. First templates: `no-classical-key-transport` (source scope), `uses-mlkem-provider` (dependency scope), `negotiates-hybrid-mlkem` (deployment scope). Exit: every verdict lists scope, evidence, missing evidence, date, and limitations; missing evidence yields `unknown`; known-good and known-bad fixtures per template.

## R3 — Evidence graph and re-evaluation
Graph of assets, records, claims, evidence, and verdicts; stable fingerprints across line movement; verdict diffs between scans and releases; regression flags. Exit: inferred links never shown as observed; verdict changes always explained.

## R4 — Signed evidence records
Content-hashed verdict bundles with a detached signature made with the operator's own key (never a key held by the PostQuantum authors), verifiable offline. Evaluate interoperable formats (e.g. in-toto/DSSE attestations) and a post-quantum signature option (ML-DSA) for the records themselves. Exit: third-party verification without PostQuantum installed; tampering detected in tests.

## R5 — Deployment evidence collectors
Authorized, bounded collectors that produce evidence for deployment-scope claims: TLS and SSH handshake observation (negotiated groups and signature algorithms), certificate metadata. Exit: explicit allowlist; non-invasive probes; scope recorded in every evidence item.

## R6 — CI and governance
GitHub Action that evaluates claims on pull requests; policy gates on verdicts, never on a composite score; baselines. Exit: least-privilege tokens; advisory mode proven before blocking.

## R7 — Commercial layer (outside this repository)
Multi-repository claim tracking, dashboard, evidence retention, auditor exports, self-hosted deployment. Offered under separate terms per LICENSING.md. Exit: security and privacy review, access-control and backup/restore tests.

## Built-in scanner
Maintained as a zero-dependency fallback for environments without other tools. Improvements limited to correctness and coverage reporting; language-aware parsing is imported via CBOM rather than rebuilt.

Every release records commit, tests, coverage, limitations, dependency and security review, schema versions, and artifact hashes.
