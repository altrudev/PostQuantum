# Product specification

## Definition
PostQuantum is an evidence-led assurance tool for post-quantum migration. It takes cryptographic inventories (its own, or CycloneDX CBOMs produced by other scanners), links them into an evidence graph, and evaluates specific, scoped migration claims against defined evidence requirements. Each verdict is a reproducible, signed evidence record that lists its scope, evidence, date, and limitations.

## Problem
Cryptographic discovery is now widely available: open-source CBOM generators and commercial platforms already produce inventories, and many commercial tools add a single readiness score. What organizations still cannot do is **prove a specific migration claim**, for example "service X negotiates hybrid ML-KEM in production" or "release 4.2 contains no RSA key transport", in a form an auditor, regulator, or customer can check. Inventories show what was found; scores compress uncertainty into a number. Neither says what is proven, what is not, and why.

## Positioning
| | Typical scanners and platforms | PostQuantum |
|---|---|---|
| Output | Inventory (CBOM) and/or readiness score | Verdict on a named claim, with evidence and gaps |
| Missing data | Often scored or omitted | Stays `unknown`, never counted as safe |
| Discovery | Core product | Imported from any CycloneDX CBOM; built-in scanner is a fallback |
| Audit trail | Varies | Content-hashed, signed evidence records, verifiable offline |

PostQuantum does not compete on discovery breadth. It consumes other tools' inventories and adds the assurance layer on top.

## Users
Security and platform engineers proving migration progress; product security teams answering customer and regulator questionnaires; auditors and assessors; risk owners; developers gating releases on claims.

## Core concepts
- **Inventory record**: a cryptographic asset with provenance (source tool and version, location, observation method, timestamp).
- **Claim**: a precise statement about a named asset, version, and scope, written from a template (e.g. `negotiates-hybrid-mlkem`, `no-classical-key-transport`, `code-signing-uses-mldsa`).
- **Evidence requirement profile**: the evidence a claim template needs before it can be `verified` (see ASSURANCE_MODEL.md).
- **Verdict**: `verified`, `partial`, `unknown`, `not_compliant`, or `detected`, with the evidence used, the evidence missing, and limitations.
- **Evidence record**: the verdict plus its inputs, content-hashed and signed by the organization that ran the evaluation (never by the PostQuantum authors).

## Workflows
1. Import inventories: CycloneDX CBOMs from external tools, plus the built-in scanner.
2. Normalize records into the evidence graph, keeping observed and inferred links distinct.
3. State claims in plain English or from templates for named assets and scopes; pqdocket shows the exact claim it evaluated.
4. Evaluate claims against requirement profiles, including attempts to disprove them; produce verdicts and a gap list where every gap names the action that would close it ("to verify this, provide: negotiated group from a TLS handshake of host Y").
5. Collect missing evidence with authorized collectors (e.g. TLS handshake observation) or attach it manually.
6. Sign verdicts as evidence records: a self-verifying offline HTML file with outside time stamps.
7. Re-evaluate on new scans; diff verdicts between releases and flag regressions.

## Functional requirements
- Import and export CycloneDX CBOM (1.6+), preserving fields PostQuantum does not interpret.
- Record provenance for every inventory record and evidence item.
- Distinguish key establishment, signatures, symmetric encryption, hashes, KDFs, MACs, RNGs, and key management.
- Versioned claim templates and evidence requirement profiles, each tested with known-good and known-bad fixtures.
- Verdicts list scope, evidence used, evidence missing, date, tool versions, and limitations.
- Signed, content-hashed evidence records, verifiable offline without PostQuantum.
- Versioned standards registry with source and publication status.
- Local by default; any network collection is opt-in, allowlisted, and bounded.

## Non-functional requirements
Deterministic verdicts for unchanged inputs, rules, and profiles; explainable output; safe malformed-input handling; bounded CPU, memory, and network; versioned schemas; no secret material in logs or records.

## Success measures
Share of claims reaching a definite verdict; accuracy of verdicts on expert-reviewed fixtures; actionability of gap lists; interoperability with external CBOM tools; time to answer an audit question with a verifiable record.

## Boundaries
PostQuantum is a tool; its authors are not a verifier, auditor, or certification body and never sign or vouch for users' verdicts. No blanket readiness score; no certification or whole-system quantum-safe claim; no quantum-computer timeline prediction; no inference of runtime use from lexical matches; no attempt to out-scan dedicated discovery tools.
