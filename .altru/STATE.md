# STATE - PostQuantum (pqdocket)
Updated: 2026-12-15 by chat session on the VPS (~/PostQuantum)

## Now
v0.3.0 released (R0-R2). Branch altru/coverage-local-ci -> 0.4.0: key/certificate parsing, build/deploy files scanned, GitHub Actions replaced by local scripts, SECURITY.md points to private vulnerability reporting. R4 (signed records) is next; spec drafted, waiting for Val's pick of signing approach.

## Last session (2026-12-15)
- Val's calls: R4 before R3; local scripts instead of GitHub Actions; keep private vulnerability reporting (already enabled) and say so plainly; scan Dockerfile/.pem/.env etc.
- New src/pqdocket/keymaterial.py: stdlib DER/PEM/OpenSSH parsing -> rules PQC-CERT-001/002, PQC-PKEY-001, PQC-SSH-001 (confidence high). New lexical rules PQC-GEN-001..003 (key-generation commands).
- Key bytes never reach a report (PEM bodies, base64 lines, SSH key data excluded); .env values hidden.
- PEM scanning is one linear pass (a regex version took 70 s on 20k BEGIN lines); 300k-mutation fuzz of the parser raised nothing.
- scripts/check.sh (every installed Python 3.11-3.14, per-version .venv-X) and scripts/release.sh (dry run by default, --publish tags and creates the GitHub release with SHA256SUMS). .github/workflows removed.

## Next
1. Val picks R4 signing approach (A hybrid Ed25519+ML-DSA-65 recommended) -> build R4 per .altru/specs/r4-signed-records.md.
2. Publish v0.4.0 with scripts/release.sh --publish when Val says.

## Gotchas
- VPS has Python 3.12 and 3.14 only; 3.11 and 3.13 are not checked locally (check.sh says so).
- `pqdocket check` does not yet use the new structural key/cert findings; it still uses its own disproof grep (KEY_PATTERNS). Wire them in when touching check.
- pytest addopts already has -q; don't pass -q again or the pass count disappears.
- Rules are hardcoded in rules.py; standards/registry.yaml is not loaded by code yet.
- Unknown key OIDs (e.g. composite ML-DSA drafts) produce no finding yet.
- Repo settings: use gh on the VPS (signed in as altrudev).
- Releases are not signed until R4; release_evidence says so.
