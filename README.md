# PostQuantum Checker

**Cryptographic discovery, post-quantum migration analysis, and evidence-led assurance.**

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
pqcheck scan . --format json --output pqc-report.json
pytest
```

## Current capabilities
- Recursive local source scan for initial cryptographic indicators.
- Line-level evidence, rule IDs, confidence, and file SHA-256.
- JSON report output and versioned schema.
- Tests for representative detection cases.

## Not implemented
Semantic/data-flow analysis; lockfile/SBOM correlation; TLS/SSH/VPN/certificate inspection; runtime-use verification; PQC correctness/interoperability tests; risk scoring; migration automation; dashboard; GitHub App.

## Layout
- `docs/`: product, architecture, threat model, assurance, risk, roadmap, backlog.
- `standards/`: versioned algorithm registry.
- `schemas/`: machine-readable report schema.
- `src/pqcheck/`: CLI and discovery engine.
- `tests/`: unit tests and regression fixtures.
- `.github/workflows/`: CI.

## Standards references
- NIST FIPS 203 / ML-KEM: https://csrc.nist.gov/pubs/fips/203/final
- NIST FIPS 204 / ML-DSA: https://csrc.nist.gov/pubs/fips/204/final
- NIST FIPS 205 / SLH-DSA: https://csrc.nist.gov/pubs/fips/205/final
- NIST PQC project: https://csrc.nist.gov/projects/post-quantum-cryptography
- NIST IR 8547: https://csrc.nist.gov/pubs/ir/8547/ipd

Verify current authoritative publication/revision status before making normative or compliance claims.

## Security
Reports may contain sensitive paths and source excerpts. Treat them as confidential. Never scan systems without authorization. Do not commit secrets, private keys, or unredacted production reports.

## Release discipline
Only claim capabilities that are implemented, tested, documented, and represented in the capability matrix. This project does not certify systems or guarantee security.
