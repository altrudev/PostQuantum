# Product specification

## Definition
PostQuantum Checker is a cryptographic inventory, post-quantum migration analysis, and evidence-led assurance platform. It discovers mechanisms across source, dependencies, build artifacts, protocols, certificates, and infrastructure, then links findings to assets and verifiable remediation.

## Problem
Organizations lack a reliable inventory of where cryptography is used, which assets depend on it, whether an implementation is active, and what must change. Algorithm-name searches miss indirect dependencies and overstate exposure when matches occur in comments, tests, or dead code.

## Users
Developers; platform and security engineers; product security teams; enterprise risk owners; auditors and assessors.

## Workflows
1. Scan local repositories, source bundles, manifests, and SBOMs.
2. Build a provenance-rich cryptographic inventory.
3. Correlate references with dependencies and runtime paths.
4. Inspect protocols, certificates, endpoints, and deployment configuration.
5. Classify quantum relevance by primitive and use case.
6. Prioritize using confidentiality lifetime, asset criticality, and migration constraints.
7. Generate remediation tasks and verification tests.
8. Re-scan and compare evidence across releases.

## Functional requirements
- Inventory algorithm, operation, provider, version, parameter set, key size, protocol, asset, source, and evidence state where known.
- Every finding includes provenance, scanner/rule version, timestamp, confidence, and reproducible evidence.
- Distinguish key establishment, signatures, symmetric encryption, hashes, KDFs, MACs, RNGs, and key management.
- Maintain a versioned standards registry with source and publication status.
- Correlate manifests, lockfiles, SBOMs, native libraries, providers, and call sites.
- Inspect TLS, SSH, VPN, certificates, firmware signing, and update paths within authorized scope.
- Provide machine-readable reports and configurable CI gates.
- Keep local scanning local by default; remote integrations require opt-in and least privilege.

## Non-functional requirements
Deterministic findings for unchanged inputs/rules; explainable output; safe malformed-file handling; bounded CPU/memory/network; versioned schemas; no secret material in logs.

## Success measures
Precision/recall by rule and language; evidence actionability; inventory coverage; call-path correlation; false-positive rate; time to prioritize blockers.

## Boundaries
No quantum-computer timeline prediction, certification, blanket quantum-safe claim, or inference of runtime use from lexical matches.
