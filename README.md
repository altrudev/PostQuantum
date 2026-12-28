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

## Check your project
```bash
pqdocket check .
```
pqdocket works out which post-quantum migration claims apply to the folder (for example "no classical key establishment" or "uses ML-KEM"), checks each one, and tries to disprove it by looking where the scan itself does not: key files, Dockerfiles and deploy scripts, TLS group lists, dependency files. Each claim gets one of four verdicts: **Verified**, **Partly shown**, **Unknown** or **Not met**, with the evidence and the next step for every gap.

- The claims are saved to `pqdocket-claims.json`, so the next run checks the same things. Set `"enabled": false` on a claim to turn it off; it is then listed as not checked. The file only says which claims to check: their wording is always pqdocket's own.
- Add a claim pqdocket can't guess, in plain English: `pqdocket claim "api.example.com uses hybrid ML-KEM"`.
- Text matching alone never reaches **Verified** for source code; configuration and build files are checked by text matching and key parsing only. Give it a CBOM from a language-aware scanner with `--cbom file`. A CBOM that is merely lying in the folder comes from what is being checked, so it can count against a claim but never for it.
- The CBOM must speak for every source code and shell file. CBOMs list only files where something was found, so if your tool read the rest and found nothing, say so with `--cbom-covers "src/**"`; your statement is written into the verdict.
- Assets, keys and certificates pqdocket can't classify or read block **Verified**.
- Symlinks, unreadable folders, unknown file types, files that aren't plain text, files too large to read, and files that don't belong in a cache or version-control folder are listed as gaps and block **Verified**. The usual contents of those folders are not read, and documentation and images are searched only for PEM and SSH keys; both are named in the limits. CBOMs you didn't pass, and files that say they are pqdocket's own output or saved records, are not read, and are listed as gaps unless you `--exclude` them. Dependency folders (`node_modules`, `.venv`, `vendor`) are named in the limits.
- `--exclude "tests/**"` leaves folders out, and a **Verified** headline says how many files; `--details` shows every disproof check; `--output pqdocket-verdicts.json` writes the full result (schema `schemas/verdicts.schema.json`).
- Results are unsigned unless you ask for a signed record (below).

## Signed records
```bash
pqdocket keygen                 # once: your own Ed25519 + ML-DSA-65 key, kept in ~/.config/pqdocket/keys
pqdocket check . --sign         # writes pqdocket-record.html and pqdocket-record.json
pqdocket verify pqdocket-record.html --key-id "<the signer's key ID>" --code path/to/the/code
```
A record is the verdicts, content-hashed and signed with both Ed25519 and the post-quantum ML-DSA-65; both must verify. Open the HTML anywhere, offline, and it checks itself in the browser (Chrome, Edge, Firefox, Safari). A page can be rewritten as a whole, so when it matters use `pqdocket verify` (which also rejects any page that isn't exactly what pqdocket makes) or the OpenSSL-only steps in [docs/VERIFY.md](docs/VERIFY.md). Signing and verifying use the `openssl` program, version 3.5 or later. The record names the code it is about by a fingerprint of the folder, and `--code` checks another folder against it and says what it did not compare, such as dependency folders and `.git` (check a clean checkout, so build leftovers aren't part of it). The key is yours: the pqdocket authors never sign or vouch for verdicts. Add `--stamp` for outside time stamps from FreeTSA and from Bitcoin through OpenTimestamps (only a hash is sent); run `pqdocket stamp pqdocket-record.html` a few hours later to complete the Bitcoin one, and `pqdocket verify --online` to check it against Bitcoin. Share your full key ID (64 hex characters) where people checking your records can find it.

## Working with CBOMs
pqdocket reads and writes CycloneDX CBOMs, so it works with the inventories other scanners already produce.

```bash
# Export your scan as a CycloneDX 1.7 CBOM
pqdocket scan . --format cbom --output my-app.cdx.json

# Import CBOMs from any tool (CBOMkit, Keylens, xgrep, pqdocket...) into one inventory
pqdocket import cbomkit-output.json my-app.cdx.json --output inventory.json
```

The inventory gives every cryptographic asset a quantum-relevance class, where it was found, and which file and tool it came from, and keeps the original component unchanged. Classification uses the CBOM's `algorithmFamily` first (CycloneDX 1.7), then names and parameters; certificates, keys and protocols take the most serious class among the algorithms they reference. Anything it can't classify is listed as `unknown`, never as safe.

## Current capabilities (R0 to R2, R4 signing; key and certificate parsing)
- Recursive local source scan for initial cryptographic indicators.
- Line-level evidence, rule IDs, confidence, and file SHA-256.
- JSON report output and versioned schema.
- Hybrid (X25519MLKEM768), pre-standard (Kyber, Dilithium), JWT (RS256, ES256) and finite-field DH indicators.
- Certificates, keys and SSH keys are parsed, not text-matched: PEM or DER certificates, certificate requests, public and private keys, and OpenSSH keys report their real algorithm (RSA, EC curve, Ed25519, ML-DSA, ML-KEM, SLH-DSA) and the certificate's signature algorithm. Key bytes never appear in a report.
- Build and deploy files are scanned too (Dockerfile, Containerfile, Makefile, systemd units, `.env`), including key-generation commands (`openssl genrsa`, `dhparam`, `ssh-keygen -t rsa`). Values in `.env` files are hidden in the report.
- Oversized and unreadable files are counted as skipped, and files of types it doesn't read are counted as not scanned; nothing is dropped silently.
- Strict, versioned report schema (1.1.0), checked on every run of `scripts/check.sh`.
- Local checks on Python 3.11 to 3.14 (`scripts/check.sh`: lint, type check, tests, self-scan).
- Every release ships its own evidence record (`release-evidence.json`) and `SHA256SUMS`; from v0.8.0 also `release-signature.json`, signed with the release key and time-stamped (`pqdocket verify-release`, see SECURITY.md).
- CycloneDX CBOM import (1.6, 1.7) into a normalized, versioned inventory (`schemas/inventory.schema.json`), and CBOM export (1.7) validated against the official CycloneDX schema.
- Automatic claims check (`pqdocket check`): proposes claims, checks them with disproof attempts, explains every gap; claims file and plain-English claims.
- Signed, self-checking evidence records (`pqdocket keygen`, `check --sign`, `verify`): hybrid Ed25519 + ML-DSA-65 with the operator's own key; the HTML checks itself offline in Chromium, Firefox and WebKit.
- Tests for representative detection and false-positive cases, plus real CBOMs from CBOMkit and the official CycloneDX examples.

## Not implemented
Endpoint (TLS/SSH) collectors; semantic/data-flow analysis; lockfile/SBOM correlation; live TLS/SSH/VPN endpoint inspection; runtime-use verification; PQC correctness/interoperability tests; risk scoring; migration automation; dashboard; GitHub App.

## Layout
- `docs/`: product, architecture, threat model, assurance, risk, roadmap, backlog.
- `standards/`: versioned algorithm registry.
- `schemas/`: machine-readable report schema.
- `src/pqdocket/`: CLI and discovery engine.
- `tests/`: unit tests and regression fixtures.
- `scripts/`: local checks (`check.sh`) and releases (`release.sh`).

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
