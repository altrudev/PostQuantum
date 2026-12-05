# PostQuantum

**Evidence-led assurance for post-quantum migration: prove specific claims, not scores.**

Many tools already find cryptography and produce inventories (CBOMs) or readiness scores. PostQuantum is aimed at the next question: *can you prove this specific migration claim?* It is designed to take inventories from any CycloneDX CBOM tool (or its own scanner), evaluate named claims such as "service X negotiates hybrid ML-KEM" against defined evidence requirements, and produce signed verdicts that list what is proven, what is missing, and why. See [docs/PRODUCT_SPEC.md](docs/PRODUCT_SPEC.md) and [docs/ROADMAP.md](docs/ROADMAP.md).

Status: foundation scaffold / early MVP. This repository is not a cryptographic verifier, penetration-testing tool, certification, or proof that a system is quantum-safe.

## Principles
- Discover before judging.
- A dependency's capability does not prove application use.
- Every assurance claim needs scoped, reproducible evidence.
- Unknown is not safe and must remain visible.
- Public-key, symmetric, hash, KDF, MAC, and key-management mechanisms require distinct analysis.
- Local-first scanning; no source upload by this CLI.
- No blanket PQC-readiness score until coverage and calibration are defensible.

## Quick start
Requires Python 3.11+.

```bash
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\\Scripts\\Activate.ps1
python -m pip install -e ".[dev]"
pqdocket scan . --format json --output pqc-report.json
pytest
```

## Current capabilities (R0)
- Recursive local source scan for initial cryptographic indicators.
- Line-level evidence, rule IDs, confidence, and file SHA-256.
- JSON report output and versioned schema.
- Hybrid (X25519MLKEM768), pre-standard (Kyber, Dilithium), JWT (RS256, ES256) and finite-field DH indicators.
- Oversized and unreadable files are counted as skipped, and files of types it doesn't read (e.g. Dockerfile, .pem) are counted as not scanned; nothing is dropped silently.
- Strict, versioned report schema (1.1.0), validated in CI.
- CI on Python 3.11 to 3.14 (lint, type check, tests, self-scan).
- Every release ships its own evidence record (`release-evidence.json`) and a signed build provenance attestation.
- Tests for representative detection and false-positive cases.

## Not implemented
CBOM import/export; claims and assurance evaluator; signed evidence records for user verdicts; semantic/data-flow analysis; lockfile/SBOM correlation; TLS/SSH/VPN/certificate inspection; runtime-use verification; PQC correctness/interoperability tests; risk scoring; migration automation; dashboard; GitHub App.

## Layout
- `docs/`: product, architecture, threat model, assurance, risk, roadmap, backlog.
- `standards/`: versioned algorithm registry.
- `schemas/`: machine-readable report schema.
- `src/pqdocket/`: CLI and discovery engine.
- `tests/`: unit tests and regression fixtures.
- `scripts/`: release tooling (release evidence record).
- `.github/workflows/`: CI and release.

## Standards references
- NIST FIPS 203 / ML-KEM: https://csrc.nist.gov/pubs/fips/203/final
- NIST FIPS 204 / ML-DSA: https://csrc.nist.gov/pubs/fips/204/final
- NIST FIPS 205 / SLH-DSA: https://csrc.nist.gov/pubs/fips/205/final
- NIST FIPS 206 / FN-DSA (in development, not final): https://csrc.nist.gov/presentations/2025/fips-206-fn-dsa-falcon
- NIST PQC project: https://csrc.nist.gov/projects/post-quantum-cryptography
- NIST IR 8547: https://csrc.nist.gov/pubs/ir/8547/final

Verify current authoritative publication/revision status before making normative or compliance claims.

## Who vouches for a verdict
You do. Evidence records are signed with your own key and state what *you* evaluated. PostQuantum's authors and ALTRU.dev never sign, review, or vouch for anyone's verdicts and are not an auditor or certification body. See [LICENSING.md](LICENSING.md).

## Security
Reports may contain sensitive paths and source excerpts. Treat them as confidential. Never scan systems without authorization. Do not commit secrets, private keys, or unredacted production reports.

## Release discipline
Only claim capabilities that are implemented, tested, documented, and represented in the capability matrix. This project does not certify systems or guarantee security.

## License
Copyright © 2026 Valentyn Rukhaylo (ALTRU.dev). All rights not granted by the licenses below are reserved.

Code (`src/`, `tests/`, `schemas/`) is licensed under [Apache-2.0](LICENSE). Documentation (`docs/`, Markdown files) and the standards registry (`standards/`) are licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). See [LICENSING.md](LICENSING.md). Project names and logos are not licensed.
