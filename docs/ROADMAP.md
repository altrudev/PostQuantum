# Roadmap and release gates

Direction: PostQuantum (CLI `pqdocket`) is the assurance layer, not another scanner. Discovery is imported wherever possible; effort goes into claims, evidence, and verdicts.

## Signature features
What should make pqdocket stand out. Each is tied to a release below.

| # | Feature | What it means for the user | Release |
|---|---|---|---|
| F1 | Self-verifying evidence record | A verdict is one signed, offline HTML file. Double-click it in any browser: a plain green/amber/grey verdict, a "what's missing" list, and an in-page signature check. No install, account, or network. | R4 |
| F2 | Trusted time stamps | Each record carries outside time stamps (FreeTSA RFC 3161 and OpenTimestamps), proving when the evidence existed, so migration dates cannot be backdated. | R4 |
| F3 | Disproof-first verdicts | Before `verified`, the evaluator tries to break the claim (classical fallbacks, downgrade paths, other endpoints or versions, legacy libraries). The record lists every attempt. | R2 |
| F4 | Every unknown has a next step | Each gap names the exact action that would close it, e.g. `pqdocket collect tls api.example.com`. | R2 |
| F5 | Claims in plain English | Write `api.example.com uses hybrid ML-KEM`; pqdocket maps it to a claim template and shows the precise form it evaluated. | R2 |
| F6 | Release evidence | Every pqdocket release ships its own evidence record: reproducible build, signed artifacts, and results of all known-good and known-bad fixtures. | R0 onward |
| F7 | Verifiable badges | A README badge (e.g. "No classical key transport: verified Dec 2026") that links to the self-verifying record. | R6 |
| F8 | Questionnaire answers | Turn verdicts into ready-to-paste answers for customer security questionnaires, each linked to its record. | R6 |
| F9 | Public transparency log (opt-in) | Organizations may publish records to an append-only public log, like certificate transparency, so customers can look up vendor claims. The log stores records; it never vouches for them. | R8 |

## R0 — Foundation
Package and CLI, lexical scanner, JSON report and schema, licensing, docs, tests, CI, first release evidence record (F6). Exit: clean install; tests, lint, and schema validation pass in CI; limitations explicit.

## R1 — Inventory interoperability
CycloneDX CBOM (1.6+) import and export; normalized inventory schema; provenance per record (source tool, version, method). Built-in scanner findings exported as CBOM. Exit: round-trips CBOMs from at least two external open-source tools without losing fields; unknown fields preserved.

## R2 — Claims and assurance evaluator
Claim templates and evidence requirement profiles; verdict states; gap reports. First templates: `no-classical-key-transport` (source scope), `uses-mlkem-provider` (dependency scope), `negotiates-hybrid-mlkem` (deployment scope). Includes disproof attempts (F3), a next step for every gap (F4), and plain-English claim input (F5). Exit: every verdict lists scope, evidence, missing evidence, disproof attempts, date, and limitations; missing evidence yields `unknown`; plain-English input always shows the exact claim evaluated; known-good and known-bad fixtures per template.

## R3 — Evidence graph and re-evaluation
Graph of assets, records, claims, evidence, and verdicts; stable fingerprints across line movement; verdict diffs between scans and releases; regression flags. Exit: inferred links never shown as observed; verdict changes always explained.

## R4 — Signed evidence records
Content-hashed verdict bundles with a detached signature made with the operator's own key (never a key held by the PostQuantum authors), verifiable offline. Delivered as a self-verifying offline HTML record (F1) with outside time stamps (F2), reusing the PWX packaging and FreeTSA/OpenTimestamps work. Check current browser WebCrypto algorithm support when building the in-page verifier. Evaluate interoperable formats (e.g. in-toto/DSSE attestations) and a post-quantum signature option (ML-DSA) for the records themselves. Exit: third-party verification without PostQuantum installed, in a browser and on the command line; tampering and backdating detected in tests; record works fully offline.

## R5 — Deployment evidence collectors
Authorized, bounded collectors that produce evidence for deployment-scope claims: TLS and SSH handshake observation (negotiated groups and signature algorithms), certificate metadata. Exit: explicit allowlist; non-invasive probes; scope recorded in every evidence item.

## R6 — CI and governance
GitHub Action that evaluates claims on pull requests; policy gates on verdicts, never on a composite score; baselines; verifiable badges (F7); questionnaire answers (F8). Exit: least-privilege tokens; advisory mode proven before blocking.

## R7 — Commercial layer (outside this repository)
Multi-repository claim tracking, dashboard, evidence retention, auditor exports, self-hosted deployment. Offered under separate terms per LICENSING.md. Exit: security and privacy review, access-control and backup/restore tests.

## R8 — Public transparency log (opt-in)
Append-only public log for evidence records (F9), modelled on certificate transparency: inclusion proofs, signed tree heads, independent monitors. Publishing is always the operator's choice. Exit: log stores and proves inclusion only; it never signs or endorses verdicts; privacy review of published fields.

## Built-in scanner
Maintained as a zero-dependency fallback for environments without other tools. Improvements limited to correctness and coverage reporting; language-aware parsing is imported via CBOM rather than rebuilt.

Every release records commit, tests, coverage, limitations, dependency and security review, schema versions, and artifact hashes, published as that release's own evidence record (F6).
